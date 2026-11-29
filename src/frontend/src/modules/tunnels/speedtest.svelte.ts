import { t } from "../../data/locale.svelte";
import { ask } from "../../utils/confirm.svelte";

import type { TunnelSpeed, TunnelSpeedState } from "../../types";
import { toast } from "../../utils/events";
import { fetcher, HttpError } from "../../utils/fetcher";

const POLL_MS = 1000;

function refusalOf(error: unknown): { status: number; text: string; noIperf3: boolean } {
  if (!(error instanceof HttpError)) return { status: 0, text: "", noIperf3: false };
  try {
    const body = JSON.parse(error.message) as { error?: string; iperf3?: boolean };
    return { status: error.status, text: body.error ?? "", noIperf3: body.iperf3 === false };
  } catch {
    return { status: error.status, text: error.message, noIperf3: false };
  }
}

/* The daemon's words for a refusal or a failed direction, in the person's language; one it does not know as it is. */
const SAID: Record<string, () => string> = {
  "a speed test is already running": () => t("A speed test is already running"),
  "iperf3 is being installed": () => t("iperf3 is being installed"),
  "the node is excluded": () => t("Excluded nodes are not measured"),
  "the node is not used by the tunnel": () => t("The tunnel does not use this node"),
  "the tunnel is off": () => t("The tunnel is off"),
  "the tunnel's uplink is not up": () => t("The tunnel's uplink is not up"),
  "no tunnel with this id": () => t("Save the tunnel first"),
  "no node with this key": () => t("Save the tunnel first"),
  "no iperf3 server is set": () => t("Choose an iperf3 server in Settings"),
  "the last test is still stopping": () => t("Wait a moment before the next speed test"),
  "the speed test did not start": () => t("The speed test did not start"),
  "iperf3 is already installed": () => t("iperf3 is installed"),
  "opkg is not available: install iperf3 by hand": () =>
    t("opkg is not available: install iperf3 by hand"),
  "busy: a test or an install is running": () => t("A speed test is already running"),
  "not enough free space for iperf3": () => t("Not enough free space for iperf3"),
  "another opkg is running; try again later": () => t("Another opkg is running; try again later"),
  "the Entware repository cannot be reached": () => t("The Entware repository cannot be reached"),
  "iperf3 is not in the Entware package lists": () =>
    t("iperf3 is not in the Entware package lists"),
  "opkg did not finish in time": () => t("opkg did not finish in time"),
  "opkg finished, but iperf3 is not there": () => t("opkg finished, but iperf3 is not there"),
  "the node did not come up in time": () => t("The node did not come up in time"),
  "the node did not start": () => t("The node did not start"),
  "iperf3 did not finish in time": () => t("iperf3 did not finish in time"),
  "no data passed": () => t("No data passed"),
  cancelled: () => t("Speed test cancelled"),
};
const PREFIXES: [string, () => string][] = [
  ["the node does not answer: ", () => t("The node does not answer: {why}")],
  ["the test tunnel stopped: ", () => t("The test tunnel stopped: {why}")],
];

export function speedSaid(text: string): string {
  const known = SAID[text];
  if (known) return known();
  for (const [prefix, said] of PREFIXES)
    if (text.startsWith(prefix)) return said().replace("{why}", () => text.slice(prefix.length));
  return text;
}

/* "218" from 218.4, "9.6" below ten, "—" for a direction that failed. */
export function mbpsText(v: number | null | undefined): string {
  if (v === null || v === undefined || !Number.isFinite(v)) return "—";
  return v < 10 ? v.toFixed(1) : String(Math.round(v));
}

export function speedText(s: TunnelSpeed | undefined): string {
  if (!s || (s.down === null && s.up === null)) return "—";
  return `${mbpsText(s.down)} / ${mbpsText(s.up)}`;
}

/* The one speed test the daemon runs at a time, polled only while it or an install of iperf3 runs. */
class SpeedTest {
  state = $state<TunnelSpeedState | null>(null);
  /* Raised when a test ends; a node table re-reads its rows then. */
  finished = $state(0);
  #timer: ReturnType<typeof setTimeout> | null = null;
  #seq = -1;
  #after: { tunnel: string; key: string } | null = null;

  get busy(): boolean {
    return Boolean(this.state?.running || this.state?.installing);
  }

  runningOn(tunnel: string, key: string) {
    const r = this.state?.running;
    return r && r.tunnel === tunnel && r.key === key ? r : null;
  }

  #adopt(next: TunnelSpeedState) {
    const seq = next.last?.seq ?? 0;
    const ended = this.#seq >= 0 && seq !== this.#seq;
    const installed = this.state?.installing === true && !next.installing;
    this.#seq = seq;
    this.state = next;
    if (ended) {
      this.finished++;
      if (next.last?.outcome === "stale")
        toast.warning(t("The node changed during the speed test; nothing was kept"));
    }
    if (installed) this.#installed(next);
    this.#schedule();
  }

  #schedule() {
    if (this.#timer !== null) clearTimeout(this.#timer);
    this.#timer = null;
    if (this.busy) this.#timer = setTimeout(() => void this.load(), POLL_MS);
  }

  async load(): Promise<void> {
    try {
      this.#adopt(await fetcher.get<TunnelSpeedState>("/tunnels/speedtest", { quiet: true }));
    } catch {
      this.#schedule();
    }
  }

  async start(tunnel: string, key: string): Promise<void> {
    try {
      this.#adopt(
        await fetcher.post<TunnelSpeedState>(
          "/tunnels/speedtest",
          { id: tunnel, key },
          { quiet: true },
        ),
      );
    } catch (error) {
      const r = refusalOf(error);
      if (r.noIperf3) return void this.#offerInstall(tunnel, key);
      if (r.status === 429) return void toast.info(t("Wait a moment before the next speed test"));
      toast.error(r.text ? speedSaid(r.text) : t("Request failed"));
      void this.load();
    }
  }

  async cancel(): Promise<void> {
    try {
      this.#adopt(await fetcher.delete<TunnelSpeedState>("/tunnels/speedtest", { quiet: true }));
      toast.info(t("Speed test cancelled"));
    } catch {
      toast.error(t("Request failed"));
    }
  }

  async #offerInstall(tunnel: string, key: string) {
    const ok = await ask({
      tone: "warn",
      icon: "download",
      title: t("Install iperf3?"),
      message: t(
        "The speed test needs iperf3, which is not installed. firc can install it from Entware now (opkg install iperf3, about 230 KB). Nothing else needs it; opkg remove iperf3 takes it away.",
      ),
      confirm: t("Install"),
    });
    if (!ok) return;
    try {
      this.#after = { tunnel, key };
      this.#adopt(
        await fetcher.post<TunnelSpeedState>("/tunnels/speedtest/install", {}, { quiet: true }),
      );
      toast.info(t("Installing iperf3…"));
    } catch (error) {
      this.#after = null;
      const r = refusalOf(error);
      toast.error(r.text ? speedSaid(r.text) : t("Request failed"));
    }
  }

  #installed(next: TunnelSpeedState) {
    const after = this.#after;
    this.#after = null;
    if (!next.iperf3) {
      toast.error(
        `${t("iperf3 was not installed")}: ${speedSaid(next.installError) || t("Request failed")}. ${t("By hand: opkg install iperf3")}`,
      );
      return;
    }
    toast.success(t("iperf3 installed"));
    if (after) void this.start(after.tunnel, after.key);
  }

  stop() {
    if (this.#timer !== null) clearTimeout(this.#timer);
    this.#timer = null;
  }
}

export const speedtest = new SpeedTest();
