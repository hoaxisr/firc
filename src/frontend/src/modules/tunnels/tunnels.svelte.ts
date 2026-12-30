import { fetchInterfaces, interfaces } from "../../data/interfaces.svelte";
import { t } from "../../data/locale.svelte";
import { loadSettings, settings } from "../settings/settings.svelte";
import { loadStrategies, strategiesFresh } from "./strategies.svelte";

import { changes } from "../../data/changes";
import type {
  DesyncGroup,
  DesyncKey,
  DesyncMemoryRes,
  Tunnel,
  TunnelHeader,
  TunnelHeadersRes,
  TunnelNodeFirst,
  TunnelPreview,
  TunnelPreviewRow,
  TunnelProbeRow,
  TunnelsRes,
  TunnelState,
} from "../../types";
import { overlay, toast } from "../../utils/events";
import { fetcher, HttpError } from "../../utils/fetcher";
import { inboundRefusal } from "./inbounds";
import { switchedOrder, switchRefusal } from "./node-card";
import { lacksTestFile } from "./speed-choice";
import { deviceProblem, fetchViaRefusal, restartingDevices } from "./tunnel-editor";
import {
  defaultDesyncTunnel,
  defaultTunnel,
  desyncRefusal,
  fieldRefusal,
  MAX_TUNNELS,
  normalizeTunnel,
  plain,
  probeRefusal,
  savedNotApplied,
  withKey,
  type ClientTunnel,
  type TunnelFieldError,
} from "./tunnels-data";

export const STATE_POLL_MS = 2000 as const;
const STRATEGY_COUNTS_MS = 10_000 as const;
const STATE_TIMEOUT_MS = 4000 as const;
const MEMORY_TIMEOUT_MS = 10000 as const;

export class TunnelsStore {
  data = $state<ClientTunnel[]>([]);
  #baseline = $state("[]");
  loaded = $state(false);
  fetchError = $state(false);
  saving = $state(false);
  switching = $state(0);
  fieldError = $state<TunnelFieldError | null>(null);
  states = $state<TunnelState[]>([]);
  statesAt = $state(0);
  statesSeq = $state(0);
  headerDefaults = $state<TunnelHeader[]>([]);
  polling = $state(false);
  nodeRows = $state<Record<string, TunnelPreviewRow[]>>({});
  desyncRows = $state<Record<string, DesyncKey[]>>({});
  desyncGroups = $state<Record<string, DesyncGroup[]>>({});
  desyncFull = $state<Record<string, boolean>>({});
  desyncStale = $state<Record<string, boolean>>({});

  #desyncBusy = new Map<string, symbol>();
  #dispose: (() => void) | null = null;
  #active = false;
  #unwatch: (() => void)[] = [];
  #seq = 0;
  #taken = 0;
  #pollFailing = false;

  constructor() {
    this.#dispose = $effect.root(() => {
      $effect(() => {
        if (typeof window === "undefined" || !this.canSave) return;
        const guard = (event: BeforeUnloadEvent) => event.preventDefault();
        window.addEventListener("beforeunload", guard);
        return () => window.removeEventListener("beforeunload", guard);
      });
    });
  }

  get dirty() {
    if (this.data.some(lacksTestFile)) return true;
    return JSON.stringify(plain($state.snapshot(this.data) as Tunnel[])) !== this.#baseline;
  }

  get link(): string[] {
    const link = settings.saved["app.link"];
    return Array.isArray(link) ? (link as string[]) : [];
  }

  // The settings tab may never have been opened. Only a new OpkgTun
  // needs the default, and switching prefixes back must keep its draft.
  async initOpkgHealth(tunnel: ClientTunnel): Promise<boolean> {
    if (tunnel.opkgHealth !== undefined) return true;
    if (!settings.loaded && !(await loadSettings())) {
      toast.error(t("Request failed"));
      return false;
    }
    const value = settings.saved["app.check.opkgHealth"];
    tunnel.opkgHealth = typeof value === "boolean" ? value : true;
    return true;
  }

  get deviceBlocked() {
    return this.data.some((tn) => this.deviceProblemOf(tn) !== null);
  }

  get canSave() {
    return this.dirty && !this.saving && this.switching === 0 && !this.deviceBlocked;
  }

  revealDeviceProblem() {
    toast.error(t("Fix the highlighted tunnel device before saving"));
    const input = document.querySelector<HTMLInputElement>('input.num[aria-invalid="true"]');
    input?.scrollIntoView({ block: "center" });
    input?.focus();
  }

  deviceProblemOf(tunnel: Tunnel, tr: (key: string) => string = (key) => key): string | null {
    if (this.isSaved(tunnel.id)) return null;
    return deviceProblem(
      tunnel.device,
      $state.snapshot(this.data) as Tunnel[],
      tunnel.id,
      tr,
      interfaces.list,
    );
  }

  #adopt(tunnels: Tunnel[]) {
    const normalized = tunnels.map(normalizeTunnel);
    this.#baseline = JSON.stringify(plain(normalized));
    const keys = new Map(this.data.map((tn) => [tn.id, tn.key]));
    this.data = normalized.map((tn) => {
      const key = keys.get(tn.id);
      return key ? { ...tn, key } : withKey(tn);
    });
  }

  #followSwitches() {
    if (this.saving) return;
    const base = JSON.parse(this.#baseline) as Tunnel[];
    let changed = false;
    for (const saved of base) {
      const enable = this.stateOf(saved.id)?.enable;
      if (enable === undefined || enable === saved.enable) continue;
      const draft = this.data.find((tn) => tn.id === saved.id);
      if (draft && draft.enable === saved.enable) draft.enable = enable;
      saved.enable = enable;
      changed = true;
    }
    if (changed) this.#baseline = JSON.stringify(base);
  }

  get restarting(): string[] {
    return restartingDevices(
      JSON.parse(this.#baseline) as Tunnel[],
      plain($state.snapshot(this.data) as Tunnel[]),
    );
  }

  #asSaved(tunnel: Tunnel): boolean {
    const draft = JSON.stringify(plain([tunnel])[0]);
    return (JSON.parse(this.#baseline) as Tunnel[]).some(
      (tn) => tn.id === tunnel.id && JSON.stringify(tn) === draft,
    );
  }

  isSaved(id: string): boolean {
    return (JSON.parse(this.#baseline) as Tunnel[]).some((tn) => tn.id === id);
  }

  savedOf(id: string): Tunnel | undefined {
    return (JSON.parse(this.#baseline) as Tunnel[]).find((tn) => tn.id === id);
  }

  othersOf(id: string): Tunnel[] {
    return [
      ...(JSON.parse(this.#baseline) as Tunnel[]),
      ...($state.snapshot(this.data) as Tunnel[]),
    ].filter((tn) => tn.id !== id);
  }

  get canAdd() {
    return this.loaded && this.data.length < MAX_TUNNELS;
  }

  refusalFor(id: string): TunnelFieldError | null {
    return this.fieldError && this.fieldError.tunnel === id ? this.fieldError : null;
  }

  get looseRefusal(): TunnelFieldError | null {
    const e = this.fieldError;
    return e && !this.data.some((tn) => tn.id === e.tunnel) ? e : null;
  }

  stateOf(id: string): TunnelState | undefined {
    return this.states.find((s) => s.id === id);
  }

  isGone(id: string): boolean {
    return this.statesAt > 0 && !this.stateOf(id);
  }

  async load(): Promise<void> {
    try {
      const answer = await fetcher.get<TunnelsRes>("/tunnels", { quiet: true });
      this.#adopt(answer?.tunnels ?? []);
      this.loaded = true;
      this.fetchError = false;
    } catch (error) {
      this.fetchError = true;
      console.error("Failed to load tunnels:", error instanceof Error ? error.name : "error");
    }
  }

  addTunnel() {
    if (!this.canAdd) return;
    const taken = [
      ...(JSON.parse(this.#baseline) as Tunnel[]),
      ...($state.snapshot(this.data) as Tunnel[]),
    ];
    this.data.push(withKey(defaultTunnel(taken)));
  }

  addDesyncTunnel() {
    if (!this.canAdd) return;
    const taken = [
      ...(JSON.parse(this.#baseline) as Tunnel[]),
      ...($state.snapshot(this.data) as Tunnel[]),
    ];
    this.data.push(withKey(defaultDesyncTunnel(taken)));
  }

  async loadDesync(id: string): Promise<void> {
    if (this.#desyncBusy.has(id)) return;
    const token = Symbol(id);
    this.#desyncBusy.set(id, token);
    try {
      const answer = await fetcher.get<DesyncMemoryRes>(
        `/tunnels/${encodeURIComponent(id)}/desync`,
        { quiet: true, signal: AbortSignal.timeout(STATE_TIMEOUT_MS) },
      );
      if (this.#desyncBusy.get(id) !== token) return;
      this.desyncRows[id] = answer?.keys ?? [];
      this.desyncGroups[id] = answer?.groups ?? [];
      this.desyncFull[id] = answer?.full ?? false;
      this.desyncStale[id] = false;
    } catch (error) {
      if (this.#desyncBusy.get(id) !== token) return;
      if (error instanceof HttpError && (error.status === 404 || error.status === 409)) {
        this.desyncRows[id] = [];
        this.desyncGroups[id] = [];
        this.desyncFull[id] = false;
      }
      this.desyncStale[id] = true;
      console.error(
        "Failed to load the desync memory:",
        error instanceof Error ? error.name : "error",
      );
    } finally {
      if (this.#desyncBusy.get(id) === token) this.#desyncBusy.delete(id);
    }
  }

  stopDesync(id: string): void {
    this.#desyncBusy.delete(id);
    this.desyncStale[id] = false;
  }

  async clearDesync(id: string): Promise<boolean> {
    try {
      await fetcher.post(`/tunnels/${encodeURIComponent(id)}/desync/clear`, {}, { quiet: true });
    } catch (error) {
      const known = error instanceof HttpError && [404, 409, 503].includes(error.status);
      toast[known ? "warning" : "error"](desyncRefusal(error, t));
      return false;
    }
    this.desyncRows[id] = [];
    this.desyncFull[id] = false;
    this.desyncGroups[id] = (this.desyncGroups[id] ?? []).map((group) => ({ ...group, keys: [] }));
    const state = this.stateOf(id);
    if (state?.desyncKeys) state.desyncKeys = 0;
    return true;
  }

  async wholeMemory(id: string): Promise<DesyncMemoryRes> {
    const answer = await fetcher.get<DesyncMemoryRes>(
      `/tunnels/${encodeURIComponent(id)}/desync?all=1`,
      { quiet: true, signal: AbortSignal.timeout(MEMORY_TIMEOUT_MS) },
    );
    return answer ?? {};
  }

  async forgetDesync(id: string, { key, proto }: DesyncKey): Promise<void> {
    try {
      const path = `/tunnels/${encodeURIComponent(id)}/desync/forget`;
      await fetcher.post(path, { key, proto }, { quiet: true });
      const state = this.stateOf(id);
      if (state?.desyncKeys) state.desyncKeys--;
    } catch (error) {
      if (!(error instanceof HttpError && error.status === 404)) throw error;
    }
    this.desyncRows[id] = (this.desyncRows[id] ?? []).filter(
      (row) => row.key !== key || row.proto !== proto,
    );
    this.#desyncBusy.delete(id);
    void this.loadDesync(id);
  }

  removeTunnel(id: string) {
    const index = this.data.findIndex((tunnel) => tunnel.id === id);
    if (index >= 0) this.data.splice(index, 1);
  }

  async saveChanges(): Promise<void> {
    if (!this.saving && this.deviceBlocked) {
      this.revealDeviceProblem();
      return;
    }
    if (!this.canSave) return;
    this.saving = true;
    this.fieldError = null;
    for (const tn of this.data) {
      if (lacksTestFile(tn)) {
        const error = t("Enter the address of a test file: without it speed cannot be measured");
        this.fieldError = { tunnel: tn.id, field: "bandwidth.url", error };
        this.saving = false;
        return;
      }
      const refusal = inboundRefusal(
        tn.inbounds,
        this.data.filter((o) => o.key !== tn.key),
        this.link,
        t,
      );
      if (refusal) {
        this.fieldError = { tunnel: tn.id, field: refusal.field, error: refusal.text };
        this.saving = false;
        return;
      }
    }
    overlay.show(t("saving changes..."));
    try {
      const body = { tunnels: plain($state.snapshot(this.data) as Tunnel[]) };
      const answer = await fetcher.put<TunnelsRes>("/tunnels", body);
      this.#adopt(answer?.tunnels ?? body.tunnels);
      this.#taken = this.#seq;
      toast.success(t("Saved"));
      void fetchInterfaces();
      void this.pollState();
    } catch (error) {
      const refusal = fieldRefusal(error);
      this.fieldError = refusal && { ...refusal, error: fetchViaRefusal(refusal.error, t) };
      if (savedNotApplied(error)) await this.load();
    } finally {
      overlay.hide();
      this.saving = false;
    }
  }

  async refresh(id: string): Promise<void> {
    try {
      const answer = await fetcher.post<{ queued?: boolean }>(
        `/tunnels/${encodeURIComponent(id)}/refresh`,
        {},
      );
      const saved = this.savedOf(id);
      if (answer?.queued) toast.success(t("Subscriptions are being refreshed"));
      else if (!saved?.sources.some((src) => src.kind === "subscription"))
        toast.info(t("No subscriptions to refresh"));
      else if (!(this.stateOf(id)?.enable ?? saved.enable))
        toast.info(t("The tunnel is off: its subscriptions refresh once it is on"));
      else toast.warning(t("Subscriptions not refreshed: the tunnel's uplink is down"));
      void this.pollState();
    } catch {
      return;
    }
  }

  async restart(id: string): Promise<void> {
    try {
      await fetcher.post(`/tunnels/${encodeURIComponent(id)}/restart`, {}, { quiet: true });
      toast.success(t("Restart requested"));
      void this.pollState();
    } catch (error) {
      if (error instanceof HttpError && error.status === 409) {
        toast.warning(t("The tunnel is not running, nothing to restart"));
      } else {
        toast.error(t("Request failed"));
      }
    }
  }

  async switchNode(id: string, key: string): Promise<{ active: boolean; after: number } | string> {
    this.switching++;
    try {
      const answer = await fetcher.post<TunnelNodeFirst>(
        `/tunnels/${encodeURIComponent(id)}/nodes/first`,
        { key },
        { quiet: true },
      );
      this.#takeOrder(id, answer?.order ?? [], key);
      const after = this.#seq;
      void this.pollState();
      return { active: answer?.active === true, after };
    } catch (error) {
      return switchRefusal(error, t);
    } finally {
      this.switching--;
    }
  }

  #takeOrder(id: string, order: string[], key: string) {
    const base = JSON.parse(this.#baseline) as Tunnel[];
    const saved = base.find((tn) => tn.id === id);
    if (!saved) return;
    const draft = this.data.find((tn) => tn.id === id);
    if (draft) draft.order = switchedOrder(draft.order, saved.order, order, key);
    saved.order = [...order];
    this.#baseline = JSON.stringify(base);
  }

  async preview(tunnel: Tunnel, signal?: AbortSignal): Promise<TunnelPreview> {
    return await fetcher<TunnelPreview>("/tunnels/preview", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ tunnel: plain([tunnel])[0] }),
      quiet: true,
      signal,
    });
  }

  async probe(
    tunnel: Tunnel,
    {
      keys,
      onRows,
      everyMs = 1000,
    }: {
      keys?: string[];
      onRows?: (rows: TunnelProbeRow[], total: number) => void;
      everyMs?: number;
    } = {},
  ): Promise<TunnelProbeRow[] | null> {
    let running = true;
    const poll = async () => {
      while (running) {
        await new Promise((r) => setTimeout(r, everyMs));
        if (!running) break;
        const got = await fetcher
          .get<{ total?: number; nodes?: TunnelProbeRow[] }>("/tunnels/probe", { quiet: true })
          .catch(() => null);
        if (running && got?.total) onRows?.(got.nodes ?? [], got.total);
      }
    };
    if (onRows) void poll();
    try {
      const answer = await fetcher.post<{ nodes?: TunnelProbeRow[] }>(
        "/tunnels/probe",
        {
          ...(this.#asSaved(tunnel) ? { id: tunnel.id } : { tunnel: plain([tunnel])[0] }),
          ...(keys ? { keys } : {}),
        },
        { quiet: true },
      );
      return answer?.nodes ?? [];
    } catch (error) {
      toast.error(probeRefusal(error, t));
      return null;
    } finally {
      running = false;
    }
  }

  async loadHeaderDefaults(): Promise<void> {
    try {
      const answer = await fetcher.get<TunnelHeadersRes>("/tunnels/headers", { quiet: true });
      this.headerDefaults = answer?.headers ?? [];
    } catch (error) {
      console.error(
        "Failed to load the subscription headers:",
        error instanceof Error ? error.name : "error",
      );
    }
  }

  pollState = async (): Promise<boolean> => {
    const seq = ++this.#seq;
    try {
      const answer = await fetcher.get<{ tunnels?: TunnelState[] }>("/tunnels/state", {
        quiet: true,
        signal: AbortSignal.timeout(STATE_TIMEOUT_MS),
      });
      if (seq <= this.#taken) return true;
      this.#taken = seq;
      this.states = answer?.tunnels ?? [];
      this.statesAt = performance.now();
      this.statesSeq = seq;
      this.#followSwitches();
      if (this.#pollFailing) console.info("Tunnel state polls answer again");
      this.#pollFailing = false;
      return true;
    } catch (error) {
      if (!this.#pollFailing) {
        console.error(
          "Failed to poll tunnel state:",
          error instanceof Error ? error.name : "error",
        );
      }
      this.#pollFailing = true;
      return false;
    }
  };

  onVisibility = () => {
    this.polling = this.#active && document.visibilityState === "visible";
  };

  #refreshStrategies = async (): Promise<boolean> => {
    if (!this.data.some((tunnel) => tunnel.desync)) return true;
    await loadStrategies(true);
    return strategiesFresh();
  };

  #arm() {
    this.#unwatch = [
      changes.watch({
        part: "tunnels",
        read: this.pollState,
        pollMs: STATE_POLL_MS,
        tickMs: STATE_POLL_MS,
      }),
      changes.watch({
        part: "strategies",
        read: this.#refreshStrategies,
        pollMs: STATE_POLL_MS,
        tickMs: STRATEGY_COUNTS_MS,
        gapMs: STATE_POLL_MS,
      }),
    ];
  }

  #disarm() {
    for (const off of this.#unwatch) off();
    this.#unwatch = [];
    this.polling = false;
  }

  async setActive(active: boolean): Promise<void> {
    if (active === this.#active) return;
    this.#active = active;
    if (typeof document === "undefined") return;
    if (!active) {
      document.removeEventListener("visibilitychange", this.onVisibility);
      this.#disarm();
      return;
    }
    document.addEventListener("visibilitychange", this.onVisibility);
    this.#arm();
    this.onVisibility();
    const first = this.polling ? this.pollState() : Promise.resolve();
    const headers =
      this.headerDefaults.length === 0 ? this.loadHeaderDefaults() : Promise.resolve();
    if (!this.loaded && !this.dirty) await this.load();
    await Promise.all([first, headers]);
  }

  handleSaveShortcut = (event: KeyboardEvent) => {
    if (!this.#active) return;
    if (
      (event.ctrlKey || event.metaKey) &&
      event.key.toLowerCase() === "s" &&
      (this.canSave || this.deviceBlocked)
    ) {
      event.preventDefault();
      void this.saveChanges();
    }
  };

  destroy() {
    this.#active = false;
    this.#disarm();
    if (typeof document !== "undefined") {
      document.removeEventListener("visibilitychange", this.onVisibility);
    }
    this.#dispose?.();
    this.#dispose = null;
  }
}
