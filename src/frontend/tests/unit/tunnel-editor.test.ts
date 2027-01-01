import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import type { IfaceItem } from "../../src/data/iface-choices.ts";
import ru from "../../src/locales/ru.json" with { type: "json" };
import {
  agoText,
  checkView,
  descriptionProblem,
  deviceProblem,
  excludedLast,
  fetchViaOptions,
  fetchViaRefusal,
  formatRate,
  keepHidden,
  latencyOf,
  linkName,
  linkProblem,
  listFetchViaOptions,
  middleEllipsis,
  nodeSpeedView,
  orderAfterDrop,
  orderByLatency,
  parseUplink,
  policiesLeaving,
  probeWins,
  reasonText,
  restartingDevices,
  routerName,
  routerWrite,
  selectOrder,
  skippedLabels,
  subscriptionError,
  subscriptionHint,
  subscriptionIntervals,
  subscriptionProblem,
  toggleExclude,
  uniqueByKey,
  uplinkOptions,
  uplinkValue,
  wouldCycle,
} from "../../src/modules/tunnels/tunnel-editor.ts";
import type { Tunnel } from "../../src/types.ts";
import { installSvelteRunesMocks } from "../mocks/setup-svelte-runes.ts";

installSvelteRunesMocks();
const { freeDevice, normalizeBandwidth, normalizeTunnel, plain } =
  await import("../../src/modules/tunnels/tunnels-data.ts");

const t = (key: string) => key;

const tn = (id: string, device: string, extra: Partial<Tunnel> = {}): Tunnel => ({
  id,
  device,
  enable: true,
  active: 1,
  by: "connection",
  interval: 60,
  silence: 20,
  failback: true,
  filter: "",
  filterNot: "",
  order: [],
  exclude: [],
  sources: [],
  uplink: { kind: "auto", ref: "" },
  advanced: { ca: "", insecure: false, timeout: 8, kernelTcp: false, fingerprint: "" },
  ...extra,
});

const probe = (key: string, ms: number | null) => ({
  key,
  ok: ms !== null,
  why: ms === null ? "timeout" : "",
  handshakeMs: ms,
  firstByteMs: ms === null ? null : ms + 20,
});

describe("dropping a node", () => {
  // Catches a drop that writes only the moved key, leaving the rest of the visible order to the daemon's source order.
  it("writes the whole visible order with the node moved before the target", () => {
    assert.deepStrictEqual(orderAfterDrop(["a", "b", "c", "d"], "d", "b", "before"), [
      "a",
      "d",
      "b",
      "c",
    ]);
  });

  // Catches the drop edge ignored, so a node dropped on the lower half lands above its target.
  it("puts the node after the target on the lower edge", () => {
    assert.deepStrictEqual(orderAfterDrop(["a", "b", "c", "d"], "a", "c", "after"), [
      "b",
      "c",
      "a",
      "d",
    ]);
  });

  // Catches a drop onto itself or onto a vanished row duplicating or losing a key.
  it("leaves the order as it is when the node is dropped on itself or on an unknown row", () => {
    assert.deepStrictEqual(orderAfterDrop(["a", "b", "c"], "b", "b", "after"), ["a", "b", "c"]);
    assert.deepStrictEqual(orderAfterDrop(["a", "b", "c"], "b", "zz", "before"), ["a", "b", "c"]);
    assert.deepStrictEqual(orderAfterDrop(["a", "b", "c"], "zz", "a", "before"), ["a", "b", "c"]);
  });
});

describe("keys the filter hides", () => {
  // Catches a drop writing only the visible rows, erasing the place of a node the filter hides right now.
  it("keeps hidden ordered keys after the visible ones on a drop", () => {
    const moved = orderAfterDrop(["a", "b"], "b", "a", "before");
    assert.deepStrictEqual(keepHidden(moved, ["a", "h", "b"]), ["b", "a", "h"]);
  });

  // Catches the latency sort erasing hidden ordered keys the same way.
  it("keeps hidden ordered keys after the visible ones on a latency sort", () => {
    const sorted = orderByLatency(["a", "b"], { a: probe("a", 80), b: probe("b", 10) });
    assert.deepStrictEqual(keepHidden(sorted, ["a", "h", "b"]), ["b", "a", "h"]);
  });
});

describe("excluded nodes to the end", () => {
  // Catches excluded nodes left in place, the others reshuffled, or the input array mutated.
  it("moves excluded keys after the rest, each group keeping its order", () => {
    const visible = ["a", "x", "b", "y", "c"];
    assert.deepStrictEqual(excludedLast(visible, ["y", "x"]), ["a", "b", "c", "x", "y"]);
    assert.deepStrictEqual(visible, ["a", "x", "b", "y", "c"]);
    assert.deepStrictEqual(excludedLast(visible, []), visible);
    assert.deepStrictEqual(excludedLast(visible, ["gone"]), visible);
  });
});

describe("sorting by latency", () => {
  // Catches an excluded fast node sorted above the ones that carry traffic.
  it("puts excluded nodes after every other, fastest first among them", () => {
    const probes = { a: probe("a", 90), b: probe("b", 15), c: probe("c", 40), d: probe("d", 5) };
    assert.deepStrictEqual(orderByLatency(["a", "b", "c", "d"], probes, ["b", "d"]), [
      "c",
      "a",
      "d",
      "b",
    ]);
  });

  // Catches a sort by the handshake, which ranks a near relay of a far exit first.
  it("ranks by the first byte through the node, not the handshake to it", () => {
    const probes = {
      jp: { key: "jp", ok: true, why: "", handshakeMs: 18, firstByteMs: 1400 },
      nl: { key: "nl", ok: true, why: "", handshakeMs: 113, firstByteMs: 300 },
    };
    assert.deepStrictEqual(orderByLatency(["jp", "nl"], probes), ["nl", "jp"]);
  });

  // Catches a sort by name instead of the measured latency.
  it("puts measured nodes first, fastest first", () => {
    const probes = {
      a: probe("a", 90),
      b: probe("b", 15),
      c: probe("c", 40),
    };
    assert.deepStrictEqual(orderByLatency(["a", "b", "c"], probes), ["b", "c", "a"]);
  });

  // Catches a failed node sorted as zero milliseconds, so the dead one goes first.
  it("puts failed nodes last and unmeasured ones between, each keeping its place", () => {
    const probes = {
      a: probe("a", null),
      c: probe("c", 50),
      d: probe("d", null),
      e: probe("e", 10),
    };
    assert.deepStrictEqual(orderByLatency(["a", "b", "c", "d", "e", "f"], probes), [
      "e",
      "c",
      "b",
      "f",
      "a",
      "d",
    ]);
  });

  // Catches an unstable sort reshuffling nodes of equal latency.
  it("keeps the order of nodes with the same latency", () => {
    const probes = { a: probe("a", 30), b: probe("b", 30), c: probe("c", 5) };
    assert.deepStrictEqual(orderByLatency(["a", "b", "c"], probes), ["c", "a", "b"]);
  });
});

describe("rows from the daemon", () => {
  // Catches a repeated key kept, or the later copy kept instead of the first.
  it("keeps the first row of each key in its place", () => {
    const rows = [
      { key: "c", n: 1 },
      { key: "a", n: 2 },
      { key: "a", n: 3 },
      { key: "b", n: 4 },
      { key: "c", n: 5 },
    ];
    assert.deepStrictEqual(uniqueByKey(rows), [
      { key: "c", n: 1 },
      { key: "a", n: 2 },
      { key: "b", n: 4 },
    ]);
  });
});

describe("the include switch", () => {
  // Catches the switch adding a key twice or never taking it back out.
  it("adds a key to exclude and removes it again", () => {
    assert.deepStrictEqual(toggleExclude(["x"], "y"), ["x", "y"]);
    assert.deepStrictEqual(toggleExclude(["x", "y"], "x"), ["y"]);
  });
});

describe("the uplink choice", () => {
  // Catches a chain walk that stops after one hop and lets 0 -> 1 -> 2 -> 0 through.
  it("sees a cycle through a chain of tunnels", () => {
    const set = [
      tn("t0", "tunvless0"),
      tn("t1", "tunvless1", { uplink: { kind: "tunnel", ref: "t2" } }),
      tn("t2", "tunvless2", { uplink: { kind: "tunnel", ref: "t0" } }),
    ];
    assert.strictEqual(wouldCycle(set, "t0", "t1"), true);
    assert.strictEqual(wouldCycle(set, "t0", "t2"), true);
    assert.strictEqual(wouldCycle(set, "t1", "t0"), false);
  });

  // Catches a tunnel offered itself as its own way out.
  it("calls choosing itself a cycle", () => {
    assert.strictEqual(wouldCycle([tn("t0", "tunvless0")], "t0", "t0"), true);
  });

  // Catches the walk looping forever on a cycle that does not pass through the asking tunnel.
  it("ends on a cycle among other tunnels", () => {
    const set = [
      tn("t0", "tunvless0"),
      tn("t1", "tunvless1", { uplink: { kind: "tunnel", ref: "t2" } }),
      tn("t2", "tunvless2", { uplink: { kind: "tunnel", ref: "t1" } }),
    ];
    assert.strictEqual(wouldCycle(set, "t0", "t1"), false);
  });

  // Catches blackhole or a tunnel's own device offered, a WAN or tunnel interface hidden, the rest shown open, a description or the provider tag lost, or a cyclic tunnel left choosable.
  it("offers wan and tunnel interfaces, the rest folded under more, and other tunnels", () => {
    const set = [
      tn("t0", "tunvless0"),
      tn("t1", "tunvless1", { uplink: { kind: "tunnel", ref: "t0" } }),
      tn("t2", "tunvless2"),
    ];
    const ifaces = [
      { id: "ppp0", name: "Internet", role: "wan" as const },
      { id: "blackhole" },
      { id: "tunvless1", role: "tunnel" as const },
      { id: "tunvless2", role: "tunnel" as const },
      { id: "br0", name: "Home", role: "lan" as const },
      { id: "eth2.1", role: "other" as const },
      { id: "nwg1", ndmsName: "Wireguard1", role: "tunnel" as const },
    ];
    const options = uplinkOptions(set[0], set, ifaces, t);
    assert.deepStrictEqual(
      options.map((o) => [o.value, Boolean(o.disabled), Boolean(o.hidden)]),
      [
        ["auto", false, false],
        ["iface:ppp0", false, false],
        ["iface:nwg1", false, false],
        ["__more__", false, false],
        ["iface:br0", false, true],
        ["iface:eth2.1", false, true],
        ["tunnel:t1", true, false],
        ["tunnel:t2", false, false],
      ],
    );
    assert.ok(options.find((o) => o.value === "tunnel:t1")?.hint);
    assert.deepStrictEqual([options[1].label, options[1].description], ["Internet", "ppp0"]);
    assert.strictEqual(options[1].tag, "provider");
    assert.deepStrictEqual([options[2].label, options[2].description], ["Wireguard1", "nwg1"]);
    assert.strictEqual(options[2].tag, undefined);
    assert.strictEqual(options[3].expanded, false);
    assert.strictEqual(options[3].separator, true);
  });

  // Catches the folded section staying shut over the chosen uplink, or the toggle not reaching the caller.
  it("opens the rest when the chosen uplink is in it, and on the toggle", () => {
    const ifaces = [
      { id: "ppp0", role: "wan" as const },
      { id: "eth3", role: "other" as const },
    ];
    const chosen = tn("t0", "tunvless0", { uplink: { kind: "iface", ref: "eth3" } });
    const open = uplinkOptions(chosen, [chosen], ifaces, t);
    assert.strictEqual(open.find((o) => o.value === "iface:eth3")?.hidden, false);
    assert.strictEqual(open.find((o) => o.value === "__more__")?.expanded, true);

    const plain = tn("t0", "tunvless0");
    let toggled = 0;
    const shut = uplinkOptions(plain, [plain], ifaces, t, { onToggle: () => toggled++ });
    shut.find((o) => o.value === "__more__")?.toggle?.();
    assert.strictEqual(toggled, 1);
    const forced = uplinkOptions(plain, [plain], ifaces, t, { opened: true });
    assert.strictEqual(forced.find((o) => o.value === "iface:eth3")?.hidden, false);
  });

  // Catches the saved interface vanishing from the list when it is down, so the select reads empty.
  it("keeps the chosen interface even when the router does not list it", () => {
    const self = tn("t0", "tunvless0", { uplink: { kind: "iface", ref: "Wireguard3" } });
    const options = uplinkOptions(self, [self], [{ id: "PPPoE0" }], t);
    assert.ok(options.some((o) => o.value === "iface:Wireguard3"));
  });

  // Catches the select value and the uplink drifting apart, writing iface:auto or an empty tunnel ref.
  it("round-trips the uplink through the select value", () => {
    for (const u of [
      { kind: "auto", ref: "" },
      { kind: "iface", ref: "PPPoE0" },
      { kind: "tunnel", ref: "t1" },
    ] as const) {
      assert.deepStrictEqual(parseUplink(uplinkValue(u)), u);
    }
    assert.strictEqual(uplinkValue({ kind: "auto", ref: "x" }), "auto");
  });
});

describe("which tunnels a save restarts", () => {
  const base = () => [
    tn("t0", "tunvless0", {
      sources: [{ id: "0000000a", kind: "link", link: "vless://a@h:1#A" }],
    }),
    tn("t1", "tunvless1"),
  ];

  // Catches a run-affecting field left out of the comparison, so the warning stays silent.
  it("names a tunnel whose run-affecting field changed", () => {
    const edits: ((x: Tunnel) => void)[] = [
      (x) => (x.device = "tunvless5"),
      (x) => (x.active = 2),
      (x) => (x.by = "site"),
      (x) => (x.interval = 30),
      (x) => (x.silence = 5),
      (x) => (x.failback = false),
      (x) => (x.advanced.timeout = 3),
      (x) => (x.advanced.insecure = true),
      (x) => (x.advanced.ca = "/opt/ca.pem"),
      (x) => (x.uplink = { kind: "iface", ref: "PPPoE0" }),
      (x) => (x.enable = false),
    ];
    for (const edit of edits) {
      const after = base();
      edit(after[0]);
      assert.deepStrictEqual(restartingDevices(base(), after), [after[0].device], String(edit));
    }
  });

  // Catches a node-list edit, which the daemon sends to the running tunvless, announced as a restart.
  it("names nothing for an edit of the nodes alone", () => {
    const withSub = () => [
      tn("t0", "tunvless0", {
        sources: [
          { id: "0000000a", kind: "link", link: "vless://a@h:1#A" },
          { id: "0000000b", kind: "subscription", name: "P", url: "https://a.b/c", interval: 3600 },
        ],
      }),
    ];
    const edits: ((x: Tunnel) => void)[] = [
      (x) => (x.sources[0] = { id: "0000000a", kind: "link", link: "vless://b@h:1#A" }),
      (x) => (x.sources = x.sources.slice(1)),
      (x) => (x.order = ["0000000a:A"]),
      (x) => (x.exclude = ["0000000a:A"]),
      (x) => (x.filter = "NL"),
      (x) => Object.assign(x.sources[1], { url: "https://a.b/d" }),
      (x) => Object.assign(x.sources[1], { interval: 86400 }),
      (x) => Object.assign(x.sources[1], { name: "Q" }),
    ];
    for (const edit of edits) {
      const after = withSub();
      edit(after[0]);
      assert.deepStrictEqual(restartingDevices(withSub(), after), [], String(edit));
    }
  });

  // Catches every tunnel named on any edit, or new tunnels announced as restarts.
  it("names neither untouched nor new tunnels", () => {
    const after = [...base(), tn("t9", "tunvless9")];
    after[1].silence = 1;
    assert.deepStrictEqual(restartingDevices(base(), after), ["tunvless1"]);
  });

  // Catches a tunnel switched on or off left out, though its connections drop all the same.
  it("names a tunnel switched off, but not one that stays off", () => {
    const after = base();
    after[0].enable = false;
    assert.deepStrictEqual(restartingDevices(base(), after), ["tunvless0"]);
    const offBefore = base();
    offBefore[1].enable = false;
    const offAfter = base();
    offAfter[1].enable = false;
    offAfter[1].active = 3;
    assert.deepStrictEqual(restartingDevices(offBefore, offAfter), []);
  });

  // Catches a kernelTcp toggle left out of the comparison, though the daemon restarts the tunnel for it.
  it("restartingDevices names a kernelTcp toggle", () => {
    const on = base();
    on[0].advanced.kernelTcp = true;
    assert.deepStrictEqual(restartingDevices(base(), on), ["tunvless0"]);
    assert.deepStrictEqual(restartingDevices(on, base()), ["tunvless0"]);
  });

  it("names no restart for a fallback moved from one target to another", () => {
    const before = [tn("a", "tunvless0", { desync: true, desyncFallback: "iface:PPPoE0" })];
    const after = [tn("a", "tunvless0", { desync: true, desyncFallback: "iface:Wireguard0" })];
    assert.deepStrictEqual(restartingDevices(before, after), []);
  });

  it("names a restart for a fallback set or unset", () => {
    const none = [tn("a", "tunvless0", { desync: true, desyncFallback: "" })];
    const set = [tn("a", "tunvless0", { desync: true, desyncFallback: "iface:PPPoE0" })];
    assert.deepStrictEqual(restartingDevices(none, set), ["tunvless0"]);
    assert.deepStrictEqual(restartingDevices(set, none), ["tunvless0"]);
  });
});

describe("device names", () => {
  // Catches a device name the daemon refuses passing in the editor, or a taken one.
  it("refuses names outside tunvless0..99 and names used twice", () => {
    const set = [tn("t0", "tunvless0"), tn("t1", "tunvless1")];
    assert.strictEqual(deviceProblem("tunvless1", set, "t0") !== null, true);
    assert.strictEqual(deviceProblem("tunvless01", set, "t0") !== null, true);
    assert.strictEqual(deviceProblem("tunvless100", set, "t0") !== null, true);
    assert.strictEqual(deviceProblem("eth0", set, "t0") !== null, true);
    assert.strictEqual(deviceProblem("tunvless0", set, "t0"), null);
    assert.strictEqual(deviceProblem("tunvless99", set, "t0"), null);
  });

  // Catches opkgtun refused, or tunvless1 and opkgtun1 accepted together (they share one device number).
  it("accepts opkgtun and counts a number once across both prefixes", () => {
    const set = [tn("t0", "tunvless0"), tn("t1", "tunvless1")];
    assert.strictEqual(deviceProblem("opkgtun5", set, "t0"), null);
    assert.strictEqual(deviceProblem("opkgtun1", set, "t0") !== null, true);
    assert.strictEqual(deviceProblem("opkgtun100", set, "t0") !== null, true);
    assert.strictEqual(deviceProblem("opkgtun01", set, "t0") !== null, true);
  });

  // Catches the PR's single 0..99 bound for both stems, or the router's OpkgTun limit put on tunvless.
  it("holds opkgtun to N 0..16 and leaves tunvless at 0..99", () => {
    const set = [tn("t0", "tunvless0")];
    assert.strictEqual(deviceProblem("opkgtun17", set, "t0") !== null, true);
    assert.strictEqual(deviceProblem("opkgtun99", set, "t0") !== null, true);
    assert.strictEqual(deviceProblem("opkgtun16", set, "t0"), null);
    assert.strictEqual(deviceProblem("tunvless17", set, "t0"), null);
  });
});

describe("the description field", () => {
  // Catches the 63-byte limit counted in characters, which lets 40 Cyrillic letters through to a 400.
  it("counts the limit in UTF-8 bytes, not characters", () => {
    assert.strictEqual(descriptionProblem("", t), null);
    assert.strictEqual(descriptionProblem("a".repeat(63), t), null);
    assert.notStrictEqual(descriptionProblem("a".repeat(64), t), null);
    assert.strictEqual(descriptionProblem("П".repeat(31) + "1", t), null);
    assert.notStrictEqual(descriptionProblem("П".repeat(32), t), null);
  });

  // Catches a tab, newline, DEL or C1 control character passed on for the daemon to refuse.
  it("refuses control characters", () => {
    for (const bad of ["a\tb", "a\nb", "\u0001", "a\u007f", "a\u009b"]) {
      assert.notStrictEqual(descriptionProblem(bad, t), null, JSON.stringify(bad));
    }
    assert.strictEqual(descriptionProblem("ПРАВ-1: NL «x»", t), null);
  });

  // Catches a description edit announced as a restart, though the daemon restarts nothing for it.
  it("names no restart for a description edit", () => {
    const before = [tn("a", "tunvless0")];
    const after = [tn("a", "tunvless0", { description: "PRAW-1" })];
    assert.deepStrictEqual(restartingDevices(before, after), []);
  });
});

describe("showing a link", () => {
  // Catches the name read raw, so a percent-encoded fragment shows as %20 soup.
  it("names a link by its decoded fragment", () => {
    assert.strictEqual(linkName("vless://u@h:443?security=none#my%20vps"), "my vps");
  });

  // Catches an empty name for a link without a fragment, leaving a blank row.
  it("falls back to the host without a fragment", () => {
    assert.strictEqual(linkName("vless://u@my.host:443?security=none"), "my.host");
    assert.strictEqual(linkName("vless://u@h:443#bad%E0"), "bad%E0");
  });

  // Catches the ellipsis cutting the tail, where the fragment and parameters a reader looks for are.
  it("names_a_tt_link_by_its_name_or_its_host_name", () => {
    assert.strictEqual(
      linkName(
        "tt://?AAECARN2cG4uZXhhbXBsZS5pbnZhbGlkBQRkZW1vBglwYXNzOndvcmQCDzE5Mi4wLjIuMTA6ODQ0MwhBezCCAXcwggEdoAMCAQICFGIfe_r_sBn-dfTXCocoofHDhbn0MAoGCCqGSM49BAMCMB4xHDAaBgNVBAMME3Zwbi5leGFtcGxlLmludmFsaWQwHhcNMjYxMjAxMDAwMDAwWhcNMjcxMjAxMDAwMDAwWjAeMRwwGgYDVQQDDBN2cG4uZXhhbXBsZS5pbnZhbGlkMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtYotayiyhTNLOcmqKNlFmbHmJH3J0i3hzamDIiHZq3ejjK3vlTmOpFiVH6sc6doy_4fcAX5mmZo098DAF6zbJaM5MDcwNQYDVR0RBC4wLIITdnBuLmV4YW1wbGUuaW52YWxpZIIVKi52cG4uZXhhbXBsZS5pbnZhbGlkMAoGCCqGSM49BAMCA0gAMEUCIEzYaoMEShLHrlUJjii2l1iJYcLKIeuTORpBn41utQOJAiEA4xcl_Mur46jE6K0cW8M_nWmeGcdozZqlQbiCxWN8hbI",
      ),
      "TrustTunnel (vpn.example.invalid)",
    );
    assert.strictEqual(
      linkName(
        "tt://?AAECARN2cG4uZXhhbXBsZS5pbnZhbGlkBQRkZW1vBglwYXNzOndvcmQCDzE5Mi4wLjIuMTA6ODQ0MwhBezCCAXcwggEdoAMCAQICFGIfe_r_sBn-dfTXCocoofHDhbn0MAoGCCqGSM49BAMCMB4xHDAaBgNVBAMME3Zwbi5leGFtcGxlLmludmFsaWQwHhcNMjYxMjAxMDAwMDAwWhcNMjcxMjAxMDAwMDAwWjAeMRwwGgYDVQQDDBN2cG4uZXhhbXBsZS5pbnZhbGlkMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtYotayiyhTNLOcmqKNlFmbHmJH3J0i3hzamDIiHZq3ejjK3vlTmOpFiVH6sc6doy_4fcAX5mmZo098DAF6zbJaM5MDcwNQYDVR0RBC4wLIITdnBuLmV4YW1wbGUuaW52YWxpZIIVKi52cG4uZXhhbXBsZS5pbnZhbGlkMAoGCCqGSM49BAMCA0gAMEUCIEzYaoMEShLHrlUJjii2l1iJYcLKIeuTORpBn41utQOJAiEA4xcl_Mur46jE6K0cW8M_nWmeGcdozZqlQbiCxWN8hbIMBk9mZmljZQ",
      ),
      "Office",
    );
    assert.strictEqual(linkName("tt://?AAEC"), "TrustTunnel");
  });

  it("cuts the middle of a long link and keeps both ends", () => {
    assert.strictEqual(middleEllipsis("abcdefghij", 7), "abc…hij");
    assert.strictEqual(middleEllipsis("abcdefghij", 6), "abc…ij");
    assert.strictEqual(middleEllipsis("short", 10), "short");
  });
});

describe("the card's numbers", () => {
  // Catches bytes per second shown as bits, an eighth of the real rate.
  it("shows the device's bytes per second as bits", () => {
    assert.strictEqual(formatRate(1_550_000, t), "12.4 Mbit/s");
    assert.strictEqual(formatRate(1200, t), "9.6 Kbit/s");
    assert.strictEqual(formatRate(0, t), "0 Kbit/s");
  });

  // Catches a down node's age in raw seconds or a negative age from a skewed clock.
  // Catches By latency ranking by the reply alone, which puts a slow-to-connect node first.
  it("ranks by connect plus reply", () => {
    const probes = {
      slow: { key: "slow", ok: true, why: "", handshakeMs: 300, firstByteMs: 50 },
      fast: { key: "fast", ok: true, why: "", handshakeMs: 20, firstByteMs: 100 },
    };
    assert.deepStrictEqual(orderByLatency(["slow", "fast"], probes), ["fast", "slow"]);
  });

  it("says how long ago in the largest whole unit", () => {
    assert.strictEqual(agoText(1000, 1000 - 42, t), "42 s");
    assert.strictEqual(agoText(1000, 1000 - 150, t), "2 min");
    assert.strictEqual(agoText(100000, 100000 - 7300, t), "2 h");
    assert.strictEqual(agoText(1000000, 1000000 - 3 * 86400, t), "3 d");
    assert.strictEqual(agoText(1000, 1100, t), "0 s");
  });

  // Catches the latency column showing one part of the wait instead of connect plus reply.
  it("shows connect plus reply as the latency and nothing for a failed node", () => {
    assert.strictEqual(
      latencyOf({ key: "a", ok: true, why: "", handshakeMs: 18, firstByteMs: 1400 }),
      1418,
    );
    assert.strictEqual(latencyOf(probe("a", null)), null);
    assert.strictEqual(latencyOf(undefined), null);
  });
});

describe("the node's last check", () => {
  it("shows connect plus reply as one number with its age", () => {
    const v = checkView({ ok: true, handshakeMs: 18, firstByteMs: 1400, at: 1, ageS: 148 }, 2, t);
    assert.deepStrictEqual(v, {
      main: "1418 ms",
      sub: "checked 2 min ago",
      reason: "",
      tip: "connect 18 · reply 1400 ms",
      fail: false,
    });
  });

  it("shows a connect-only check as connect and a timeless one as ok", () => {
    assert.strictEqual(
      checkView({ ok: true, handshakeMs: 230, firstByteMs: null, at: 990, ageS: 3 }, 0, t).main,
      "connect 230 ms",
    );
    const bare = checkView(
      { ok: true, handshakeMs: null, firstByteMs: null, at: 1e9, ageS: 10 },
      -5,
      t,
    );
    assert.strictEqual(bare.main, "ok");
    assert.strictEqual(bare.sub, "checked 10 s ago");
  });

  it("shows a failed check as a dash with its reason and a note under a passing one", () => {
    assert.deepStrictEqual(
      checkView(
        { ok: false, handshakeMs: null, firstByteMs: null, at: 958, ageS: 40, why: "refused" },
        2,
        t,
      ),
      { main: "—", sub: "checked 42 s ago", reason: "refused", tip: "refused", fail: true },
    );
    assert.strictEqual(
      checkView(
        { ok: true, handshakeMs: 7, firstByteMs: 3, at: 999, ageS: 1, why: "fell back" },
        0,
        t,
      ).tip,
      "connect 7 · reply 3 ms\nfell back",
    );
  });

  it("puts the coded reason under the dash and the raw why in the tip", () => {
    const c = (code: string, arg: string | undefined, why: string) => ({
      ok: false,
      handshakeMs: null,
      firstByteMs: null,
      at: 1,
      ageS: 5,
      why,
      code,
      arg,
    });
    const tr = (k: string) => (ru as Record<string, string>)[k] ?? k;
    assert.deepStrictEqual(
      checkView(c("check_url", "403", "the check URL answered 403, not 204"), 0, tr),
      {
        main: "—",
        sub: "проверен 5 с назад",
        reason: "проверочный адрес ответил 403, а не 204",
        tip: "the check URL answered 403, not 204",
        fail: true,
      },
    );
    const same = checkView(c("tls", undefined, "corrupt TLS record"), 0, t);
    assert.strictEqual(same.reason, "TLS error: corrupt TLS record");
    assert.strictEqual(same.tip, "corrupt TLS record");
    const plain = checkView(c("other", undefined, "x"), 0, t);
    assert.strictEqual(plain.reason, "x");
    assert.strictEqual(plain.tip, "x");
  });

  it("lets a manual probe win until a later check arrives", () => {
    const p = { key: "a", ok: true, why: "", handshakeMs: 1, firstByteMs: 2, after: 500 };
    const c = (at: number) => ({ ok: true, handshakeMs: 3, firstByteMs: 4, at, ageS: 0 });
    assert.strictEqual(probeWins(p, null), true);
    assert.strictEqual(probeWins(p, c(500)), true);
    assert.strictEqual(probeWins(p, c(501)), false);
    assert.strictEqual(probeWins(undefined, c(1)), false);
  });
});

describe("the subscription interval", () => {
  // Catches a saved interval outside the list showing as an empty select.
  it("offers the fixed choices and keeps an unusual saved one", () => {
    const values = (n: number) => subscriptionIntervals(n, t).map((o) => o.value);
    assert.deepStrictEqual(values(21600), ["0", "3600", "21600", "43200", "86400", "604800"]);
    assert.deepStrictEqual(values(7200), [
      "0",
      "3600",
      "21600",
      "43200",
      "86400",
      "604800",
      "7200",
    ]);
  });
});

describe("a new source", () => {
  // Catches a name the daemon refuses passing the dialog, a Cyrillic or a 64-byte one among them.
  it("takes a subscription name of 1..63 ASCII letters, digits, space . _ -", () => {
    assert.strictEqual(subscriptionProblem("Provider A-1.x_y", "https://a.b/c", [], t), null);
    assert.notStrictEqual(subscriptionProblem("", "https://a.b/c", [], t), null);
    assert.notStrictEqual(subscriptionProblem("Провайдер", "https://a.b/c", [], t), null);
    assert.notStrictEqual(subscriptionProblem("x".repeat(64), "https://a.b/c", [], t), null);
    assert.strictEqual(subscriptionProblem("x".repeat(63), "https://a.b/c", [], t), null);
  });

  // Catches two subscriptions of one name, which would share node keys' labels in the table.
  it("refuses a name another subscription of the tunnel has", () => {
    assert.notStrictEqual(subscriptionProblem("A", "https://a.b/c", ["A"], t), null);
  });

  // Catches a non-http URL or a vless link pasted as a subscription.
  it("takes only http and https URLs", () => {
    assert.notStrictEqual(subscriptionProblem("A", "ftp://a.b/c", [], t), null);
    assert.notStrictEqual(subscriptionProblem("A", "vless://u@h:1", [], t), null);
    assert.strictEqual(subscriptionProblem("A", "http://a.b/c", [], t), null);
  });

  // Catches a link of another protocol or with stray whitespace reaching the daemon.
  it("takes one vless link", () => {
    assert.strictEqual(linkProblem("vless://u@h:443#A", t), null);
    assert.notStrictEqual(linkProblem("vmess://u@h:443", t), null);
    assert.notStrictEqual(linkProblem("vless://u@h:443 vless://v@h:1", t), null);
    assert.notStrictEqual(linkProblem("", t), null);
  });

  it("hysteria2_and_hy2_links_are_accepted", () => {
    assert.strictEqual(linkProblem("hysteria2://p@h:443#A", t), null);
    assert.strictEqual(linkProblem("hy2://p@h", t), null);
  });

  it("tt_links_are_accepted_in_both_forms", () => {
    assert.strictEqual(
      linkProblem(
        "tt://?AAECARN2cG4uZXhhbXBsZS5pbnZhbGlkBQRkZW1vBglwYXNzOndvcmQCDzE5Mi4wLjIuMTA6ODQ0MwhBezCCAXcwggEdoAMCAQICFGIfe_r_sBn-dfTXCocoofHDhbn0MAoGCCqGSM49BAMCMB4xHDAaBgNVBAMME3Zwbi5leGFtcGxlLmludmFsaWQwHhcNMjYxMjAxMDAwMDAwWhcNMjcxMjAxMDAwMDAwWjAeMRwwGgYDVQQDDBN2cG4uZXhhbXBsZS5pbnZhbGlkMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtYotayiyhTNLOcmqKNlFmbHmJH3J0i3hzamDIiHZq3ejjK3vlTmOpFiVH6sc6doy_4fcAX5mmZo098DAF6zbJaM5MDcwNQYDVR0RBC4wLIITdnBuLmV4YW1wbGUuaW52YWxpZIIVKi52cG4uZXhhbXBsZS5pbnZhbGlkMAoGCCqGSM49BAMCA0gAMEUCIEzYaoMEShLHrlUJjii2l1iJYcLKIeuTORpBn41utQOJAiEA4xcl_Mur46jE6K0cW8M_nWmeGcdozZqlQbiCxWN8hbI",
        t,
      ),
      null,
    );
    assert.strictEqual(
      linkProblem(
        "tt://AAECARN2cG4uZXhhbXBsZS5pbnZhbGlkBQRkZW1vBglwYXNzOndvcmQCDzE5Mi4wLjIuMTA6ODQ0MwhBezCCAXcwggEdoAMCAQICFGIfe_r_sBn-dfTXCocoofHDhbn0MAoGCCqGSM49BAMCMB4xHDAaBgNVBAMME3Zwbi5leGFtcGxlLmludmFsaWQwHhcNMjYxMjAxMDAwMDAwWhcNMjcxMjAxMDAwMDAwWjAeMRwwGgYDVQQDDBN2cG4uZXhhbXBsZS5pbnZhbGlkMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtYotayiyhTNLOcmqKNlFmbHmJH3J0i3hzamDIiHZq3ejjK3vlTmOpFiVH6sc6doy_4fcAX5mmZo098DAF6zbJaM5MDcwNQYDVR0RBC4wLIITdnBuLmV4YW1wbGUuaW52YWxpZIIVKi52cG4uZXhhbXBsZS5pbnZhbGlkMAoGCCqGSM49BAMCA0gAMEUCIEzYaoMEShLHrlUJjii2l1iJYcLKIeuTORpBn41utQOJAiEA4xcl_Mur46jE6K0cW8M_nWmeGcdozZqlQbiCxWN8hbI",
        t,
      ),
      null,
    );
  });

  it("tt_links_with_stray_characters_are_refused", () => {
    const message = "One vless://, hysteria2://, hy2:// or tt:// link";
    assert.strictEqual(linkProblem("tt://?", t), message);
    assert.strictEqual(linkProblem("tt://?AAEC AQ", t), message);
    assert.strictEqual(linkProblem("tt://?AAEC+AQ", t), message);
    assert.strictEqual(linkProblem("tt://?AAEC/AQ", t), message);
    assert.strictEqual(linkProblem("tt://?AAECAQ#x", t), message);
  });

  it("other_schemes_stay_refused", () => {
    const message = "One vless://, hysteria2://, hy2:// or tt:// link";
    assert.strictEqual(linkProblem("vmess://u@h:443", t), message);
    assert.strictEqual(linkProblem("hysteria://p@h", t), message);
    assert.strictEqual(linkProblem("hysteria2:// ", t), message);
  });
});

describe("subscription errors", () => {
  // Catches the server's own words left untranslated, or another error rewritten.
  it("translates the placeholder prefix only", () => {
    const tr = (k: string) => (k === "the server answered: {s}" ? "сервер ответил: {s}" : k);
    assert.strictEqual(
      subscriptionError("the server answered: Please turn on HWID", tr),
      "сервер ответил: Please turn on HWID",
    );
    assert.strictEqual(subscriptionError("HTTP 503", tr), "HTTP 503");
  });

  it("suggests a client preset only when the server refuses with 403", () => {
    const tr = (k: string) => (ru as Record<string, string>)[k] ?? k;
    assert.match(
      subscriptionHint("HTTP 403", tr),
      /выберите другой пресет клиента: v2rayN или Happ/,
    );
    for (const other of ["", "HTTP 503", "HTTP 4030", "the server answered: HTTP 403"]) {
      assert.strictEqual(subscriptionHint(other, tr), "");
    }
  });

  // Catches the server's words used as a replacement pattern, so $& or $' in them turns into other text.
  it("shows dollar patterns in the server's words as they are", () => {
    assert.strictEqual(
      subscriptionError("the server answered: pay $& or $' or $$ now", t),
      "the server answered: pay $& or $' or $$ now",
    );
  });

  it("names the host the route's DNS did not resolve", () => {
    const tr = (k: string) =>
      k === "the route's DNS did not resolve {host}" ? "DNS маршрута не разрешил {host}" : k;
    assert.strictEqual(
      subscriptionError("the route's DNS did not resolve sub.$&.example", tr),
      "DNS маршрута не разрешил sub.$&.example",
    );
    assert.strictEqual(
      subscriptionError("the group's DNS did not resolve sub.example", tr),
      "the group's DNS did not resolve sub.example",
    );
  });

  it("says the connection left the addresses the route's DNS gave", () => {
    const tr = (k: string) => (ru as Record<string, string>)[k] ?? k;
    assert.strictEqual(
      subscriptionError("the connection left the addresses the route's DNS gave", tr),
      "соединение ушло с адресов, которые дал DNS маршрута",
    );
  });
});

describe("segments kernel TCP skips", () => {
  /* Catches a kernel name shown where the interface list has a description, a WAN listed, or a name lost when the list lacks it. */
  it("skippedLabels labels from the interface list, drops WANs and keeps unknown names", () => {
    const ifaces = [
      { id: "br1", name: "Home", ndmsName: "Bridge1", role: "lan" },
      { id: "ppp0", name: "Internet", ndmsName: "PPPoE0", role: "wan" },
    ] as IfaceItem[];
    assert.deepStrictEqual(skippedLabels(["br1", "ppp0", "nwg2"], ifaces), ["Home", "nwg2"]);
    assert.deepStrictEqual(skippedLabels(["br1"], []), ["br1"]);
    assert.deepStrictEqual(skippedLabels(["ppp0", "nwg2", "br1"], ifaces), ["nwg2", "Home"]);
  });
});

describe("an OpkgTun device", () => {
  // Catches freeDevice ignoring the router's interfaces, so a new tunnel takes an OpkgTun something else holds.
  it("picks the first N that no tunnel and no listed opkgtun holds", () => {
    const ifaces = [{ id: "opkgtun0" }, { id: "opkgtun1" }];
    assert.strictEqual(freeDevice([tn("t", "tunvless2")], "opkgtun", ifaces), "opkgtun3");
  });

  // Catches the listed opkgtun numbers held against tunvless, which has no router record to clash with.
  it("leaves tunvless numbers to the tunnels alone", () => {
    const ifaces = [{ id: "opkgtun0" }, { id: "tunvless1" }];
    assert.strictEqual(freeDevice([tn("t", "tunvless2")], "tunvless", ifaces), "tunvless0");
    assert.strictEqual(freeDevice([tn("t", "tunvless0")]), "tunvless1");
  });

  // Catches an opkgtun past the router's limit of 16 offered when every lower one is held.
  it("gives nothing once opkgtun0 to opkgtun16 are held", () => {
    const ifaces = Array.from({ length: 17 }, (_, n) => ({ id: `opkgtun${n}` }));
    assert.strictEqual(freeDevice([], "opkgtun", ifaces), "");
  });

  // Catches a typed N that the router already holds as another program's OpkgTun accepted.
  it("refuses an opkgtun the router already lists", () => {
    const ifaces = [{ id: "opkgtun10" }];
    assert.notStrictEqual(
      deviceProblem("opkgtun10", [], "t0", (k) => k, ifaces),
      null,
    );
    assert.strictEqual(
      deviceProblem("opkgtun11", [], "t0", (k) => k, ifaces),
      null,
    );
    assert.strictEqual(
      deviceProblem("tunvless10", [], "t0", (k) => k, ifaces),
      null,
    );
  });
});

describe("the router save hint", () => {
  // Catches the hint on a tunvless tunnel, which writes nothing to the router.
  it("is never shown for tunvless", () => {
    assert.strictEqual(routerWrite(undefined, tn("t", "tunvless3")), null);
    assert.strictEqual(
      routerWrite(tn("t", "tunvless3"), tn("t", "tunvless3", { description: "x" })),
      null,
    );
  });

  // Catches a new opkg tunnel, or one whose description changes, saved without the warning.
  it("names the OpkgTun a save writes", () => {
    assert.strictEqual(routerWrite(undefined, tn("t", "opkgtun3")), "OpkgTun3");
    assert.strictEqual(
      routerWrite(tn("t", "opkgtun3"), tn("t", "opkgtun3", { description: "NL" })),
      "OpkgTun3",
    );
  });

  // Catches the hint on a saved opkg tunnel whose record a save would not touch.
  it("stays away while the record is unchanged", () => {
    assert.strictEqual(
      routerWrite(tn("t", "opkgtun3"), tn("t", "opkgtun3", { filter: "NL", interval: 30 })),
      null,
    );
  });
});

describe("router policies", () => {
  // Catches a tunvless device given an OpkgTun name, or the name built from the wrong number.
  it("routerName names only an opkg device", () => {
    assert.strictEqual(routerName("opkgtun3"), "OpkgTun3");
    assert.strictEqual(routerName("opkgtun16"), "OpkgTun16");
    assert.strictEqual(routerName("tunvless3"), null);
  });

  // Catches the permit-loss warning missing when the switch goes off, the device changes or the tunnel is deleted, or shown when nothing leaves.
  it("policiesLeaving names the record only when its policies go", () => {
    const on = tn("t", "opkgtun3", { routerPolicies: true });
    assert.strictEqual(
      policiesLeaving(on, tn("t", "opkgtun3", { routerPolicies: false })),
      "OpkgTun3",
    );
    assert.strictEqual(
      policiesLeaving(on, tn("t", "opkgtun4", { routerPolicies: true })),
      "OpkgTun3",
    );
    assert.strictEqual(policiesLeaving(on, null), "OpkgTun3");
    assert.strictEqual(policiesLeaving(on, tn("t", "opkgtun3", { routerPolicies: true })), null);
    assert.strictEqual(policiesLeaving(tn("t", "opkgtun3"), null), null);
    assert.strictEqual(
      policiesLeaving(undefined, tn("t", "opkgtun3", { routerPolicies: true })),
      null,
    );
  });

  // Catches a routerPolicies flip read as a restart, though the daemon keeps the child running.
  it("restartingDevices ignores the routerPolicies switch", () => {
    assert.deepStrictEqual(
      restartingDevices([tn("t", "opkgtun3")], [tn("t", "opkgtun3", { routerPolicies: true })]),
      [],
    );
  });
});

describe("the failback switch", () => {
  // Catches a tunnel without failback read as off, or an off value read back as on.
  it("a tunnel without failback reads as on, an off one stays off", () => {
    assert.strictEqual(normalizeTunnel({ id: "a", device: "tunvless0" }).failback, true);
    assert.strictEqual(
      normalizeTunnel({ id: "a", device: "tunvless0", failback: false }).failback,
      false,
    );
  });
});

describe("the reason of a failed check", () => {
  it("builds the text from the code, its arg and the why", () => {
    const rows: [string, string | undefined, string, string][] = [
      ["check_url", "403", "", "the check URL answered 403, not 204"],
      ["hy2_no_answer", "443", "", "the node did not answer over QUIC on port 443"],
      ["quic_closed", "$&x", "", "the node closed the QUIC connection: $&x"],
      ["target_unreachable", "nope", "", "the node could not reach the target: nope"],
      ["target_unreachable", undefined, "", "the node could not reach the target"],
      ["tls", undefined, "corrupt TLS record", "TLS error: corrupt TLS record"],
      ["dns", undefined, "x.example: no address", "the node's name does not resolve"],
      [
        "service",
        undefined,
        "https://s.example/ fails: 403",
        "the node answers but does not pass the group's service check",
      ],
      ["other", undefined, "x", "x"],
      ["other", undefined, "", "did not answer"],
      ["upgrade_status", undefined, "upgrade answered nothing", "upgrade answered nothing"],
      ["no_such_code", undefined, "its why", "its why"],
      [undefined as unknown as string, undefined, "bare", "bare"],
    ];
    for (const [code, arg, why, want] of rows) {
      assert.strictEqual(reasonText(code, arg, why, t), want, `${code}/${arg}`);
    }
  });

  it("has a Russian and an English text for every code of tunvless but other", async () => {
    const source = await Deno.readTextFile("../tunvless/src/lib/ckcode.c");
    const named = [...source.matchAll(/^ *\[CK_\w+\] = "(\w+)",$/gm)].map((found) => found[1]);
    const codes = [...named.filter((code) => code !== "other"), "probe_timeout"];
    assert.ok(
      named.includes("other") && named.includes("tcp_refused") && named.includes("bw_failed"),
    );
    const strict = (k: string) => {
      const v = (ru as Record<string, string>)[k];
      if (v === undefined) throw new Error(`no Russian text for ${k}`);
      return v;
    };
    const seen = new Set<string>();
    for (const code of codes) {
      const text = reasonText(code, "7", "WHY", strict);
      assert.notStrictEqual(text, "WHY", code);
      assert.ok(!text.includes("{n}"), code);
      assert.notStrictEqual(reasonText(code, "7", "WHY", t), "WHY", code);
      seen.add(text);
    }
    assert.strictEqual(seen.size, codes.length);
  });
});

describe("the route a subscription is fetched through", () => {
  const iface = (id: string, role = "wan") => ({ id, role }) as IfaceItem;
  const self = tn("a", "tunvless0", { uplink: { kind: "iface", ref: "ppp0" } });
  const desync = tn("d", "tunvless1", { desync: true, description: "DPI" });
  const off = tn("w", "tunvless2", { enable: false });

  it("offers_uplink_then_router_routes_then_every_tunnel_and_interface", () => {
    const ifaces = [
      iface("ppp0"),
      iface("tunvless2", "tunnel"),
      iface("blackhole", "other"),
      iface("wg0", "tunnel"),
    ];
    const options = fetchViaOptions(self, "", [self, desync, off], ifaces, t);
    assert.deepStrictEqual(
      options.map((o) => o.value),
      ["", "wan", "a", "d", "w", "iface:ppp0", "iface:wg0"],
    );
    assert.strictEqual(options[0].label, "Tunnel uplink");
    assert.strictEqual(options[1].label, "Router routes");
    const tr = (k: string) => (ru as Record<string, string>)[k] ?? k;
    const router = fetchViaOptions(self, "wan", [self], [], tr).filter((o) => o.value === "wan");
    assert.strictEqual(router.length, 1);
    assert.strictEqual(router[0].label, "Маршруты роутера");
    assert.ok(!router[0].missing);
    assert.strictEqual(options.find((o) => o.value === "a")?.description, "this tunnel");
    assert.strictEqual(options.find((o) => o.value === "d")?.label, "tunvless1");
    assert.strictEqual(options.find((o) => o.value === "d")?.description, "DPI");
    assert.ok(options.every((o) => !o.missing));
  });

  it("keeps_a_saved_target_that_is_gone_once_and_marked", () => {
    const gone = fetchViaOptions(self, "old", [self], [], t);
    assert.deepStrictEqual(
      gone.map((o) => o.value),
      ["", "wan", "a", "old"],
    );
    assert.strictEqual(gone[3].missing, true);
    assert.strictEqual(gone[3].tag, "not on the router");
    const lost = fetchViaOptions(self, "iface:eth9", [self], [iface("eth3")], t);
    assert.deepStrictEqual(
      lost.map((o) => [o.value, o.label]),
      [
        ["", "Tunnel uplink"],
        ["wan", "Router routes"],
        ["a", "tunvless0"],
        ["iface:eth3", "eth3"],
        ["iface:eth9", "eth9"],
      ],
    );
    const kept = fetchViaOptions(self, "w", [self, off], [], t).filter((o) => o.value === "w");
    assert.strictEqual(kept.length, 1);
    assert.ok(!kept[0].missing);
  });

  it("translates_every_route_reason_with_the_targets_name", () => {
    const tr = (k: string) => (ru as Record<string, string>)[k] ?? k;
    const name = (v: string) => (v === "b" ? "tunvless1" : v === "iface:eth9" ? "Ethernet 9" : v);
    const cases: [string, string][] = [
      ["tunnel b is not up", "туннель tunvless1 не поднят"],
      ["tunnel gone is not on the router", "туннеля gone нет на роутере"],
      ["interface eth9 is not on the router", "интерфейса Ethernet 9 нет на роутере"],
      ["interface eth9 is down", "интерфейс Ethernet 9 отключён"],
      [
        "the route through b could not be set up (no free mark field)",
        "не удалось настроить маршрут через tunvless1 (no free mark field)",
      ],
      [
        "the route through iface:eth9 could not be written",
        "не удалось записать маршрут через Ethernet 9",
      ],
      ["the route through b is not set up", "маршрут через tunvless1 не настроен"],
      ["the route mark could not be set", "не удалось задать метку маршрута"],
      [
        "the local connection mark is not written yet",
        "локальная метка соединений ещё не записана",
      ],
    ];
    for (const [daemon, shown] of cases) {
      assert.strictEqual(subscriptionError(daemon, tr, name), shown);
    }
  });

  it("translates_an_interface_without_a_gateway_yet", () => {
    const tr = (k: string) => (ru as Record<string, string>)[k] ?? k;
    const name = (v: string) => (v === "iface:eth3" ? "Ethernet 3" : v);
    assert.strictEqual(
      subscriptionError("interface eth3 has no gateway yet", tr, name),
      "у интерфейса Ethernet 3 ещё нет шлюза",
    );
    assert.strictEqual(
      subscriptionError("interface eth3 has no gateway yet", t),
      "interface eth3 has no gateway yet",
    );
  });

  it("names_an_interface_by_its_bare_name_without_a_namer", () => {
    assert.strictEqual(
      subscriptionError("the route through iface:eth9 is not set up", t),
      "the route through eth9 is not set up",
    );
    assert.strictEqual(subscriptionError("interface eth9 is down", t), "interface eth9 is down");
  });

  it("shows_dollar_patterns_in_the_low_level_reason_as_they_are", () => {
    assert.strictEqual(
      subscriptionError("the route through b could not be set up ($& $')", t),
      "the route through b could not be set up ($& $')",
    );
  });
});

describe("the route a group's list is fetched through", () => {
  const iface = (id: string, role = "wan") => ({ id, role }) as IfaceItem;
  const vpn = tn("a", "tunvless0", { description: "Home" });
  const desync = tn("d", "tunvless1", { desync: true });
  const off = tn("w", "tunvless2", { enable: false });
  const ifaces = [
    iface("ppp0"),
    iface("tunvless2", "tunnel"),
    iface("blackhole", "other"),
    iface("wg0", "tunnel"),
  ];

  it("offers_wan_then_the_group_then_every_tunnel_then_the_router_interfaces", () => {
    const options = listFetchViaOptions(true, "wan", [vpn, desync, off], ifaces, t);
    assert.deepStrictEqual(
      options.map((o) => [o.value, o.label]),
      [
        ["wan", "Router routes"],
        ["group", "Its group"],
        ["a", "tunvless0"],
        ["d", "tunvless1"],
        ["w", "tunvless2"],
        ["iface:ppp0", "ppp0"],
        ["iface:wg0", "wg0"],
      ],
    );
    assert.strictEqual(options.find((o) => o.value === "a")?.description, "Home");
    assert.ok(options.every((o) => !o.missing));
  });

  it("names_the_group_route_without_a_second_through_in_russian", () => {
    const tr = (k: string) => (ru as Record<string, string>)[k] ?? k;
    const group = listFetchViaOptions(true, "wan", [], [], tr).find((o) => o.value === "group");
    assert.strictEqual(`${tr("Fetch through:")} ${group?.label}`, "Загружать через: свою группу");
    const router = listFetchViaOptions(true, "wan", [], [], tr).find((o) => o.value === "wan");
    assert.strictEqual(router?.label, "Маршруты роутера");
  });

  it("offers_no_group_route_to_a_group_that_routes_nothing", () => {
    const options = listFetchViaOptions(false, "wan", [vpn], [iface("ppp0")], t);
    assert.deepStrictEqual(
      options.map((o) => o.value),
      ["wan", "a", "iface:ppp0"],
    );
  });

  it("keeps_a_saved_target_that_is_gone_or_names_a_tunnel_device_once_and_marked", () => {
    const gone = listFetchViaOptions(true, "old", [vpn], [], t);
    assert.deepStrictEqual(
      gone.map((o) => [o.value, Boolean(o.missing)]),
      [
        ["wan", false],
        ["group", false],
        ["a", false],
        ["old", true],
      ],
    );
    assert.strictEqual(gone[3].tag, "not on the router");
    const device = listFetchViaOptions(true, "iface:tunvless2", [off], ifaces, t);
    assert.deepStrictEqual(
      device.filter((o) => o.missing).map((o) => [o.value, o.label]),
      [["iface:tunvless2", "tunvless2"]],
    );
    const kept = listFetchViaOptions(true, "w", [vpn, off], [], t);
    assert.strictEqual(kept.filter((o) => o.value === "w").length, 1);
    assert.ok(kept.every((o) => !o.missing));
  });

  it("offers_no_tunnel_role_interface_before_the_tunnels_are_known", () => {
    const unknown = listFetchViaOptions(true, "wan", [], ifaces, t, false);
    assert.deepStrictEqual(
      unknown.map((o) => o.value),
      ["wan", "group", "iface:ppp0"],
    );
    const saved = listFetchViaOptions(true, "iface:wg0", [], ifaces, t, false);
    assert.deepStrictEqual(
      saved.map((o) => [o.value, Boolean(o.missing)]),
      [
        ["wan", false],
        ["group", false],
        ["iface:ppp0", false],
        ["iface:wg0", false],
      ],
    );
  });

  it("marks_no_tunnel_shaped_route_missing_before_the_tunnels_are_known", () => {
    const unknown = listFetchViaOptions(true, "t9", [], [iface("eth3")], t, false);
    const kept = unknown.filter((o) => o.value === "t9");
    assert.strictEqual(kept.length, 1);
    assert.ok(!kept[0].missing);
    assert.strictEqual(kept[0].tag, undefined);
    const lost = listFetchViaOptions(true, "iface:eth9", [], [iface("eth3")], t, false);
    assert.strictEqual(lost.find((o) => o.value === "iface:eth9")?.missing, true);
    assert.strictEqual(
      listFetchViaOptions(true, "t9", [], [], t).find((o) => o.value === "t9")?.missing,
      true,
    );
  });

  it("translates_every_refusal_of_a_list_route", () => {
    const tr = (k: string) => (ru as Record<string, string>)[k] ?? k;
    const cases: [string, string][] = [
      [
        "fetchVia must be wan, group, a tunnel id or iface:<name>",
        "маршрут загрузки списка: wan, group, id туннеля или iface:<имя>",
      ],
      [
        'group "My VPN" fetches a list through tunnel t9, which is not there',
        "группа «My VPN» загружает список через туннель t9, которого нет",
      ],
      ["use the tunnel id, not its device", "укажите id туннеля, а не его устройство"],
      [
        "group My VPN fetches a list through tunnel t9",
        "группа «My VPN» загружает список через туннель t9",
      ],
      [
        "group My VPN fetches a list through interface tunvless3, which becomes tunnel t9's device: use the tunnel id",
        "группа «My VPN» загружает список через интерфейс tunvless3, который становится устройством туннеля t9: укажите id туннеля",
      ],
      [
        "fetchVia group is not for a list of a group whose interface is block, dns or hosts",
        "группа с интерфейсом block, dns или hosts не загружает списки через себя",
      ],
    ];
    for (const [daemon, shown] of cases) {
      assert.strictEqual(fetchViaRefusal(daemon, tr), shown);
    }
    assert.strictEqual(fetchViaRefusal("something else", tr), "something else");
  });
});

describe("node selection normalization and plain payload", () => {
  it("normalizes defaults and keeps explicit idleTimeout zero", () => {
    const def = normalizeTunnel(tn("a", "tunvless0"));
    assert.strictEqual(def.select, "order");
    assert.deepStrictEqual(def.checkUrls, []);
    assert.strictEqual("checkStatus" in def, false);
    assert.strictEqual(def.selectedCheckInterval, 0);
    assert.strictEqual(def.tolerance, 50);
    assert.strictEqual("idleTimeout" in def, false);

    const zero = normalizeTunnel(tn("a", "tunvless0", { select: "latency", idleTimeout: 0 }));
    assert.strictEqual(zero.idleTimeout, 0);

    const blank = normalizeTunnel(
      tn("a", "tunvless0", { checkUrls: ["  ", " https://a.test/ "], checkStatus: "204" }),
    );
    assert.deepStrictEqual(blank.checkUrls, ["https://a.test/"]);
    assert.strictEqual(blank.checkStatus, "204");
    const onlyBlank = normalizeTunnel(
      tn("a", "tunvless0", { checkUrls: ["  "], checkStatus: "204" }),
    );
    assert.deepStrictEqual(onlyBlank.checkUrls, []);
    assert.strictEqual("checkStatus" in onlyBlank, false);
  });

  it("trims checkUrls, drops checkStatus without URLs, and preserves idleTimeout zero in plain", () => {
    const out = plain([
      tn("a", "tunvless0", {
        select: "latency",
        checkUrls: ["  https://a.test/  ", "   ", "http://b.test/204"],
        checkStatus: "200-299",
        idleTimeout: 0,
      }),
      tn("b", "tunvless1", {
        checkUrls: ["   "],
        checkStatus: "204",
        idleTimeout: null as unknown as undefined,
      }),
    ]);
    assert.deepStrictEqual(out[0].checkUrls, ["https://a.test/", "http://b.test/204"]);
    assert.strictEqual(out[0].checkStatus, "200-299");
    assert.strictEqual(out[0].idleTimeout, 0);
    assert.deepStrictEqual(out[1].checkUrls, []);
    assert.strictEqual("checkStatus" in out[1], false);
    assert.strictEqual("idleTimeout" in out[1], false);
  });

  it("normalizes interrupt and bandwidth while preserving zero minMbps and omitting nulls", () => {
    const def = normalizeTunnel(tn("a", "tunvless0"));
    assert.strictEqual(def.interrupt, "dead");
    assert.strictEqual("bandwidth" in def, false);

    const bw = normalizeTunnel(
      tn("a", "tunvless0", {
        select: "latency",
        interrupt: "degraded",
        bandwidth: {
          url: "  http://cdn.test/probe.bin  ",
          strategy: "throughput",
          minMbps: 0,
          speedTolerance: 20,
          interval: 21600,
          timeout: 10,
          sampleMiB: 32,
          confirmations: 2,
          budgetMiB: 256,
          adaptive: true,
        },
      }),
    );
    assert.strictEqual(bw.interrupt, "degraded");
    assert.strictEqual(bw.bandwidth?.url, "http://cdn.test/probe.bin");
    assert.strictEqual(bw.bandwidth?.minMbps, 0);
    assert.strictEqual("selectedInterval" in (bw.bandwidth ?? {}), false);
    assert.strictEqual(JSON.stringify(plain([bw])), JSON.stringify([bw]));

    const cleared = plain([
      tn("a", "tunvless0", {
        bandwidth: {
          url: "   ",
          strategy: "qualify",
          speedTolerance: 20,
          interval: 21600,
          timeout: 10,
          sampleMiB: 32,
          confirmations: 2,
          budgetMiB: 256,
          adaptive: false,
        },
      }),
      tn("b", "tunvless1", {
        bandwidth: {
          url: "https://cdn.test/p",
          strategy: "throughput",
          minMbps: null as unknown as undefined,
          speedTolerance: 20,
          interval: 21600,
          timeout: 10,
          sampleMiB: 32,
          confirmations: 2,
          budgetMiB: 256,
          adaptive: true,
          selectedInterval: null as unknown as undefined,
        },
      }),
    ]);
    assert.strictEqual("bandwidth" in cleared[0], false);
    assert.strictEqual("minMbps" in (cleared[1].bandwidth ?? {}), false);
    assert.strictEqual("selectedInterval" in (cleared[1].bandwidth ?? {}), false);
  });
});

describe("switching node selection back to order", () => {
  const latency = (timeout: number) =>
    tn("a", "tunvless0", {
      select: "latency",
      failback: false,
      selectedCheckInterval: 15,
      tolerance: 80,
      idleTimeout: 600,
      advanced: { ca: "", insecure: false, timeout, kernelTcp: false, fingerprint: "" },
    });

  it("switching_latency_to_order_looks_like_a_fresh_order_tunnel", () => {
    const tunnel = latency(5);
    selectOrder(tunnel);
    assert.strictEqual(tunnel.select, "order");
    assert.strictEqual(tunnel.failback, true);
    assert.strictEqual(tunnel.advanced.timeout, 8);
    assert.strictEqual(tunnel.selectedCheckInterval, 0);
    assert.strictEqual(tunnel.tolerance, 50);
    assert.strictEqual("idleTimeout" in tunnel, false);
  });

  it("keeps a timeout the user set", () => {
    const tunnel = latency(12);
    selectOrder(tunnel);
    assert.strictEqual(tunnel.advanced.timeout, 12);
  });

  it("fills the bandwidth defaults of the daemon from a lone URL", () => {
    assert.deepStrictEqual(normalizeBandwidth({ url: " http://cdn.test/f " }), {
      url: "http://cdn.test/f",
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

  it("carries the bandwidth budget from the daemon and back", () => {
    const got = normalizeTunnel(
      tn("a", "tunvless0", {
        bandwidth: { ...normalizeBandwidth({ url: "http://cdn.test/f" })!, budgetMiB: 512 },
      }),
    );
    assert.strictEqual(got.bandwidth?.budgetMiB, 512);
    assert.strictEqual(plain([got])[0].bandwidth?.budgetMiB, 512);
  });
});

describe("nodeSpeedView", () => {
  const t = (key: string) => key;
  const inRussian = (key: string) => (ru as Record<string, string>)[key] ?? key;
  const at = (mbps: number, why?: string, ageS = 118) => ({
    mbps,
    admitted: mbps > 0,
    ageS,
    measuredAt: 1,
    ...(why === undefined ? {} : { why }),
  });
  const due = { waits: true, minimum: 0 };

  it("shows whole Mbit/s and ages the result between two answers", () => {
    assert.deepStrictEqual(nodeSpeedView(at(87.4), 2, due, t), {
      main: "87 Mbit/s",
      reason: "",
      sub: "measured 2 min ago",
      tip: "",
      tone: "",
    });
  });

  it("says a node waits for its measurement only while one is coming", () => {
    const blank = { reason: "", sub: "", tone: "none" };
    assert.deepStrictEqual(nodeSpeedView(undefined, 5, due, t), {
      ...blank,
      main: "not yet",
      tip: "The router has not measured this node yet",
    });
    assert.deepStrictEqual(nodeSpeedView(undefined, 5, { ...due, waits: false }, t), {
      ...blank,
      main: "—",
      tip: "",
    });
  });

  it("names the minimum a slow node missed, and none when none is set", () => {
    const v = nodeSpeedView(at(6.3), 0, { ...due, minimum: 50 }, t);
    assert.strictEqual(v.main, "6.3 Mbit/s");
    assert.strictEqual(v.tone, "low");
    assert.strictEqual(v.reason, "Below the set minimum of 50 Mbit/s");
    const ru50 = nodeSpeedView(at(6.3), 0, { ...due, minimum: 50 }, inRussian);
    assert.strictEqual(ru50.reason, "Ниже заданного минимума 50 Мбит/с");
    assert.strictEqual(nodeSpeedView(at(50), 0, { ...due, minimum: 50 }, t).reason, "");
    assert.strictEqual(nodeSpeedView(at(6.3), 0, due, t).tone, "");
  });

  it("gives a failed measurement its reason, not a speed of zero", () => {
    const speed = { ...at(0, "HTTP status 404"), code: "bw_status", arg: "404" };
    assert.deepStrictEqual(nodeSpeedView(speed, 0, { ...due, minimum: 50 }, t), {
      main: "failed",
      reason: "the file server answered 404",
      sub: "measured 1 min ago",
      tip: "HTTP status 404",
      tone: "fail",
    });
  });

  it("keeps the last speed beside the reason while the file server answers 429", () => {
    const speed = { ...at(87.4, "HTTP status 429"), code: "bw_limited", arg: "429" };
    const v = nodeSpeedView(speed, 0, due, t);
    assert.strictEqual(v.main, "87 Mbit/s");
    assert.strictEqual(v.reason, "the file server limits downloads (429)");
    assert.strictEqual(v.sub, "measured 1 min ago");
  });

  it("words a reason by its code alone, a code of the latency check as that check does", () => {
    const rows: [string, string | undefined, string][] = [
      ["bw_no_answer", undefined, "сервер файла не ответил"],
      ["bw_incomplete", undefined, "скачивание оборвалось или дало меньше 1 МиБ"],
      ["bw_failed", undefined, "причина не сохранилась"],
      ["bw_tls", undefined, "сервер файла: WHY"],
      ["upgrade_status", "404", reasonText("upgrade_status", "404", "WHY", inRussian)],
      ["local", undefined, reasonText("local", undefined, "WHY", inRussian)],
      ["other", undefined, "WHY"],
      ["from_the_future", "7", "WHY"],
    ];
    for (const [code, arg, want] of rows) {
      const v = nodeSpeedView({ ...at(0, "WHY"), code, arg }, 0, due, inRussian);
      assert.strictEqual(v.reason, want, code);
      assert.strictEqual(v.tip, want === "WHY" ? "" : "WHY", code);
    }
  });

  it("dates a success and a failure in the same words", () => {
    for (const mbps of [87.4, 0]) {
      assert.strictEqual(nodeSpeedView(at(mbps), 0, due, t).sub, "measured 1 min ago");
      assert.strictEqual(nodeSpeedView(at(mbps), 0, due, inRussian).sub, "замер 1 мин назад");
    }
  });
});

describe("OpkgTun node health", () => {
  it("keeps the draft across prefix changes but sends both fields only for OpkgTun", () => {
    const tunnel = normalizeTunnel({ device: "opkgtun2", opkgHealth: false, opkgHealthDelay: 0 });
    tunnel.device = "tunvless2";
    const other = plain([tunnel])[0];
    assert(!("opkgHealth" in other));
    assert(!("opkgHealthDelay" in other));
    tunnel.device = "opkgtun2";
    const opkg = plain([tunnel])[0];
    assert.strictEqual(opkg.opkgHealth, false);
    assert.strictEqual(opkg.opkgHealthDelay, 0);
  });
});
