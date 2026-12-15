import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import {
  checkedText,
  clockMinutes,
  LIVE_LOOK,
  liveKind,
  liveOfRecord,
  liveTooltip,
  type LiveKind,
} from "../../src/modules/groups/live-state.ts";

const t = (key: string) => key;
const clock = (unix: number) => `@${unix}`;

const enabled = { enable: true };

describe("a group's live state", () => {
  // Catches the daemon's answer shown over an unsaved edit or a switched-off group, or a reason mapped to another kind.
  it("reads unsaved first, then the switch, then the daemon", () => {
    const failing = { live: false, liveReason: "not-enabled" as const };
    assert.strictEqual(liveKind(enabled, true, { live: true }), "unsaved");
    assert.strictEqual(liveKind({ enable: false }, true, { live: true }), "unsaved");
    assert.strictEqual(liveKind({ enable: false }, false, failing), "disabled");
    assert.strictEqual(liveKind({ enable: false }, false, { live: true }), "disabled");
    assert.strictEqual(liveKind(enabled, false, { live: true }), "live");
    assert.strictEqual(liveKind(enabled, false, failing), "not-enabled");
    assert.strictEqual(
      liveKind(enabled, false, { live: false, liveReason: "no-interface" }),
      "no-interface",
    );
    assert.strictEqual(
      liveKind(enabled, false, { live: false, liveReason: "not-written" }),
      "not-written",
    );
    assert.strictEqual(
      liveKind(enabled, false, { live: false, liveReason: "tunnel-down" }),
      "tunnel-down",
    );
    assert.strictEqual(
      liveKind(enabled, false, { live: false, liveReason: "dns-down" }),
      "dns-down",
    );
    assert.strictEqual(
      liveKind(enabled, false, { live: false, liveReason: "disabled" }),
      "disabled",
    );
  });

  // Catches an invented icon for a group the daemon said nothing about.
  it("shows nothing it was not told", () => {
    assert.strictEqual(liveKind(enabled, false, undefined), null);
    assert.strictEqual(liveKind(enabled, false, { live: false }), null);
    assert.strictEqual(
      liveKind(enabled, false, { live: false, liveReason: "on-fire" as any }),
      null,
    );
  });

  // Catches a state getting another's icon or colour.
  it("gives each state its icon and colour", () => {
    const expected: Record<LiveKind, [string, string]> = {
      live: ["CircleCheck", "var(--green)"],
      "not-enabled": ["CircleX", "var(--red)"],
      "dns-down": ["ServerOff", "var(--red)"],
      "no-interface": ["Unplug", "var(--orange)"],
      "not-written": ["RefreshCw", "var(--orange)"],
      "tunnel-down": ["ServerOff", "var(--orange)"],
      disabled: ["PowerOff", "var(--text-2)"],
      unsaved: ["CircleDashed", "var(--text-2)"],
    };
    for (const [kind, [icon, color]] of Object.entries(expected)) {
      assert.deepStrictEqual(LIVE_LOOK[kind as LiveKind], { icon, color }, kind);
    }
  });

  // Catches an interface name used as a replacement pattern, so $& or $' in it reads as other text.
  it("names an interface with dollar patterns as it is written", () => {
    const live = liveTooltip("live", { iface: "wg$&$'" }, t, clock);
    assert.deepStrictEqual(live.lines, [
      "The group's rules are written into the router's kernel; its traffic goes through wg$&$'.",
    ]);
  });

  // Catches a block group told its traffic goes through an interface called block.
  it("says a working block group's names are answered by the daemon, not routed", () => {
    const live = liveTooltip("live", { iface: "block" }, t, clock);
    assert.strictEqual(live.title, "Working");
    assert.deepStrictEqual(live.lines, [
      "The daemon answers the group's names itself; nothing is routed.",
    ]);
  });

  it("says a working dns group resolves through its own DNS and routes nothing", () => {
    const live = liveTooltip("live", { iface: "dns" }, t, clock);
    assert.deepStrictEqual(live.lines, [
      "The daemon resolves the group's names through its own DNS; nothing is routed.",
    ]);
  });

  // Catches the interface not named where the sentence names it.
  it("names the group's interface when live and when waiting for one", () => {
    const live = liveTooltip("live", { iface: "wg0" }, t, clock);
    assert.strictEqual(live.title, "Working");
    assert.deepStrictEqual(live.lines, [
      "The group's rules are written into the router's kernel; its traffic goes through wg0.",
    ]);
    assert.strictEqual(live.footer, true);

    const waiting = liveTooltip("no-interface", { iface: "nwg1" }, t, clock);
    assert.strictEqual(waiting.title, "Waiting for interface nwg1");
    assert.deepStrictEqual(waiting.lines, [
      "Tunnel nwg1 is off or not connected, so the group's sites do not open right now.",
      "The group will start working by itself when nwg1 comes up. Or choose another interface for it.",
    ]);
    assert.strictEqual(waiting.footer, true);
  });

  // Catches tunnel-down falling back to the interface text, or the tunnel's device not named.
  it("says a tunnel with no node and points to the Tunnels tab", () => {
    const tip = liveTooltip("tunnel-down", { iface: "tunvless0" }, t, clock);
    assert.strictEqual(tip.title, "Tunnel tunvless0 has no working node");
    assert.deepStrictEqual(tip.lines, [
      "No node of tunnel tunvless0 answers right now, or the tunnel is off or restarting, so the group's sites do not open.",
      "The group starts working by itself once a node answers. The tunnel's nodes are on the Tunnels tab.",
    ]);
    assert.strictEqual(tip.error, undefined);
    assert.strictEqual(tip.footer, true);
  });

  // Catches dns-down falling back to another reason's text, or not pointing at the warning.
  it("says the DNS proxy is down and where to look", () => {
    const tip = liveTooltip("dns-down", { iface: "nwg0" }, t, clock);
    assert.strictEqual(tip.title, "DNS is not working");
    assert.deepStrictEqual(tip.lines, [
      "Another program holds firc's DNS port, so firc answers no DNS and the group's names resolve without it.",
      "The group starts working by itself once firc gets the port. The warning over the page says what to do.",
    ]);
    assert.strictEqual(tip.footer, true);
  });

  it("says the daemon keeps retrying a group that did not come up", () => {
    const tip = liveTooltip("not-enabled", { iface: "wg0" }, t, clock);
    assert.strictEqual(tip.title, "Did not come up — the daemon keeps trying");
    assert.strictEqual(tip.lines.length, 2);
    assert.match(tip.lines[1], /after 1 s, then less often, down to once a minute/);
    assert.strictEqual(tip.error, undefined);
    assert.strictEqual(tip.footer, true);
  });

  // Catches the failure time or error being dropped, or shown when the daemon did not send it.
  it("gives not-written its time and error when the daemon has them", () => {
    const failing = liveTooltip(
      "not-written",
      {
        iface: "wg0",
        netfilter: { ok: false, error: "iptables-restore: line 56 failed", since: 1790000000 },
      },
      t,
      clock,
    );
    assert.strictEqual(failing.title, "Rules are being rewritten");
    assert.strictEqual(
      failing.lines[0],
      "Since @1790000000 the router has not accepted firc's rules, and the daemon keeps rewriting them by itself. This usually happens while the firmware rebuilds its tables, and passes within a few seconds.",
    );
    assert.match(failing.lines[1], /open the Journal/);
    assert.strictEqual(failing.error, "iptables-restore: line 56 failed");
    assert.strictEqual(failing.footer, true);

    const bare = liveTooltip("not-written", { iface: "wg0", netfilter: { ok: false } }, t, clock);
    assert.strictEqual(bare.title, "Rules are being rewritten");
    assert.ok(bare.lines[0].startsWith("The router is not accepting firc's rules"), bare.lines[0]);
    assert.ok(!bare.lines[0].includes("@"), "no time without since");
    assert.strictEqual(bare.error, undefined);

    const unknown = liveTooltip("not-written", { iface: "wg0" }, t, clock);
    assert.ok(unknown.lines[0].startsWith("The router is not accepting firc's rules"));
  });

  // Catches a group whose subnet set failed told that the router refuses firc's rules.
  it("blames the subnet list when the tables are written", () => {
    const set = liveTooltip("not-written", { iface: "wg0", netfilter: { ok: true } }, t, clock);
    assert.strictEqual(set.title, "The subnet list is not written");
    assert.deepStrictEqual(set.lines, [
      "The router has not accepted the group's subnet list, and the daemon keeps rewriting it by itself: after a second, then less often, up to once a minute.",
      "Until it passes, the group's subnets route by the previous list. If there is none, the group is not in the router's rules: its subnets go direct and its sites do not open. If it lasts longer than a minute, open the Journal.",
    ]);
    assert.strictEqual(set.error, undefined);
    assert.strictEqual(set.footer, true);
  });

  // Catches a first write after start read as a failure, or hiding its error when it also fails.
  it("tells the first write after start apart, unless it is failing too", () => {
    const pending = liveTooltip(
      "not-written",
      { iface: "wg0", netfilter: { ok: false, firstWritePending: true } },
      t,
      clock,
    );
    assert.strictEqual(pending.title, "First write of the rules since start");
    assert.deepStrictEqual(pending.lines, [
      "The daemon has just started and is writing the rules. This usually takes a fraction of a second.",
    ]);
    assert.strictEqual(pending.error, undefined);
    assert.strictEqual(pending.footer, true);

    const pendingFailing = liveTooltip(
      "not-written",
      {
        iface: "wg0",
        netfilter: { ok: false, firstWritePending: true, error: "i/o error", since: 5 },
      },
      t,
      clock,
    );
    assert.strictEqual(pendingFailing.title, "Rules are being rewritten");
    assert.strictEqual(pendingFailing.error, "i/o error");
    assert.ok(pendingFailing.lines[0].startsWith("Since @5 "));
  });

  // Catches the "checked N s ago" footer on states the daemon's answer does not describe.
  it("puts the freshness footer only on the daemon's states", () => {
    assert.strictEqual(liveTooltip("disabled", { iface: "wg0" }, t, clock).footer, false);
    assert.strictEqual(liveTooltip("unsaved", { iface: "wg0" }, t, clock).footer, false);
    assert.strictEqual(liveTooltip("disabled", { iface: "wg0" }, t, clock).title, "Group off");
    assert.strictEqual(
      liveTooltip("unsaved", { iface: "wg0" }, t, clock).title,
      "Changes not saved",
    );
  });

  // Catches silence not overriding daemon states, or hiding an unsaved edit.
  it("reads no answer over every daemon state, but under an unsaved edit", () => {
    assert.strictEqual(liveKind(enabled, false, { live: true }, true), "no-answer");
    assert.strictEqual(
      liveKind(enabled, false, { live: false, liveReason: "not-enabled" }, true),
      "no-answer",
    );
    assert.strictEqual(liveKind({ enable: false }, false, undefined, true), "no-answer");
    assert.strictEqual(liveKind(enabled, false, undefined, true), "no-answer");
    assert.strictEqual(liveKind(enabled, true, { live: true }, true), "unsaved");
    assert.deepStrictEqual(LIVE_LOOK["no-answer"], {
      icon: "CircleHelp",
      color: "var(--text-2)",
    });
  });

  it("says how long the daemon has been silent", () => {
    const tip = liveTooltip("no-answer", { iface: "wg0", silentFor: 17_900 }, t, clock);
    assert.strictEqual(tip.title, "No answer from the daemon");
    assert.strictEqual(
      tip.lines[0],
      "The page has had no answer from firc for 17 s. The groups' state is unknown: the router is rebooting, the daemon is stopped or the connection is lost. The page keeps asking by itself.",
    );
    assert.strictEqual(tip.footer, false, "the age is in the sentence already");
    const long = liveTooltip("no-answer", { iface: "wg0", silentFor: 185_000 }, t, clock);
    assert.match(long.lines[0], /for 3 min\./);
  });

  // Catches a long silence reading as hundreds of seconds.
  it("counts minutes past a minute", () => {
    assert.match(checkedText(0, 59_999, t), /^Checked 59 s ago/);
    assert.match(checkedText(0, 60_000, t), /^Checked 1 min ago/);
    assert.match(checkedText(0, 150_000, t), /^Checked 2 min ago/);
  });

  it("counts whole seconds since the last check, never below zero", () => {
    assert.strictEqual(
      checkedText(10_000, 12_400, t),
      "Checked 2 s ago · updates by itself, no need to reload the page",
    );
    assert.strictEqual(checkedText(10_000, 9_000, t), checkedText(10_000, 10_000, t));
    assert.match(checkedText(10_000, 9_000, t), /Checked 0 s ago/);
  });
});

describe("clockMinutes", () => {
  it("reads hours and minutes in the browser's zone, without seconds", () => {
    assert.strictEqual(clockMinutes(new Date(2026, 9, 14, 18, 28, 45).getTime() / 1000), "18:28");
    assert.strictEqual(clockMinutes(new Date(2026, 9, 14, 7, 5, 0).getTime() / 1000), "07:05");
  });
});

describe("liveOfRecord and the check state", () => {
  it("keeps the check of each entry", () => {
    const interfaces = [
      { name: "wg0", state: "alive", since: 1, error: "", check: "blocked" },
      { name: "wg1", state: "alive", since: 1, error: "", check: "opens" },
    ];
    const got = liveOfRecord({ id: "0a000001", live: true, interfaces });
    assert.deepStrictEqual(
      got?.interfaces?.map((s) => s.check),
      ["blocked", "opens"],
    );
  });
});
