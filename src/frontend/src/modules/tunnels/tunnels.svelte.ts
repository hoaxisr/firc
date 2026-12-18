import { fetchInterfaces, interfaces } from "../../data/interfaces.svelte";
import { t } from "../../data/locale.svelte";
import { settings } from "../settings/settings.svelte";

import type {
  DesyncClearErrorBody,
  DesyncGroup,
  DesyncKey,
  PolicyFields,
  StrategiesRes,
  StrategyEntry,
  Tunnel,
  TunnelHeader,
  TunnelHeadersRes,
  TunnelPreview,
  TunnelPreviewRow,
  TunnelProbeRow,
  TunnelsRes,
  TunnelState,
} from "../../types";
import { overlay, toast } from "../../utils/events";
import { fetcher, HttpError } from "../../utils/fetcher";
import { normalizeDesyncRows } from "./desync";
import { inboundRefusal } from "./inbounds";
import { normalizePolicyFields, strategyProblem, type StrategyProblem } from "./strategies";
import { deviceProblem, restartingDevices } from "./tunnel-editor";
import {
  defaultDesyncTunnel,
  defaultTunnel,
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
const STATE_TIMEOUT_MS = 4000 as const;

/* A failed durable clear keeps the rows and shows the server message verbatim. */
export type DesyncClearError = { message: string; durabilityUnknown: boolean };

function parseClearErrorBody(error: unknown): DesyncClearErrorBody | null {
  if (!(error instanceof HttpError)) return null;
  try {
    const parsed = JSON.parse(error.message);
    if (parsed && typeof parsed === "object") return parsed as DesyncClearErrorBody;
  } catch {}
  return null;
}

export class TunnelsStore {
  data = $state<ClientTunnel[]>([]);
  #baseline = $state("[]");
  loaded = $state(false);
  fetchError = $state(false);
  saving = $state(false);
  fieldError = $state<TunnelFieldError | null>(null);
  states = $state<TunnelState[]>([]);
  statesAt = $state(0);
  headerDefaults = $state<TunnelHeader[]>([]);
  polling = $state(false);
  nodeRows = $state<Record<string, TunnelPreviewRow[]>>({});
  desyncRows = $state<Record<string, DesyncKey[]>>({});
  desyncGroups = $state<Record<string, DesyncGroup[]>>({});
  desyncStale = $state<Record<string, boolean>>({});
  desyncClearing = $state<Record<string, boolean>>({});
  desyncClearError = $state<Record<string, DesyncClearError>>({});
  /* Optional /desync top-level policy status; /state remains the primary source. */
  desyncPolicy = $state<Record<string, PolicyFields>>({});
  strategies = $state<StrategyEntry[]>([]);
  strategiesLoaded = $state(false);
  strategiesError = $state(false);

  #desyncBusy = new Map<string, symbol>();
  #strategiesBusy: Promise<void> | null = null;
  #dispose: (() => void) | null = null;
  #active = false;
  #timer: ReturnType<typeof setInterval> | null = null;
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
    return JSON.stringify(plain($state.snapshot(this.data) as Tunnel[])) !== this.#baseline;
  }

  get link(): string[] {
    const link = settings.saved["app.link"];
    return Array.isArray(link) ? (link as string[]) : [];
  }

  get deviceBlocked() {
    return this.data.some((tn) => this.deviceProblemOf(tn) !== null);
  }

  get strategyBlocked() {
    return this.data.some((tn) => this.strategyProblemOf(tn) !== null);
  }

  get canSave() {
    return this.dirty && !this.saving && !this.deviceBlocked && !this.strategyBlocked;
  }

  revealDeviceProblem() {
    toast.error(t("Fix the highlighted tunnel device before saving"));
    const input = document.querySelector<HTMLInputElement>('input.num[aria-invalid="true"]');
    input?.scrollIntoView({ block: "center" });
    input?.focus();
  }

  strategyProblemOf(tunnel: Tunnel, tr: (key: string) => string = t): StrategyProblem | null {
    return strategyProblem(tunnel, this.strategies, this.strategiesLoaded, tr);
  }

  revealStrategyProblem() {
    toast.error(t("Choose a valid strategy for every manual tunnel"));
    if (typeof document === "undefined") return;
    const error = document.querySelector<HTMLElement>("[data-desync-strategy-error]");
    error?.scrollIntoView({ block: "center" });
    error?.focus();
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
    this.#baseline = JSON.stringify(normalized);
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

  async loadStrategies(force = false): Promise<void> {
    if (this.#strategiesBusy) return this.#strategiesBusy;
    if (this.strategiesLoaded && !force) return;
    if (force) this.strategiesError = false;
    const busy = (async () => {
      try {
        const answer = await fetcher.get<StrategiesRes>("/strategies", { quiet: true });
        this.strategies = answer?.strategies ?? [];
        this.strategiesLoaded = true;
        this.strategiesError = false;
      } catch (error) {
        this.strategiesError = true;
        console.error("Failed to load strategies:", error instanceof Error ? error.name : "error");
      } finally {
        this.#strategiesBusy = null;
      }
    })();
    this.#strategiesBusy = busy;
    return busy;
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
    if (this.desyncClearing[id] || this.#desyncBusy.has(id)) return;
    const token = Symbol(id);
    this.#desyncBusy.set(id, token);
    try {
      const answer = await fetcher.get<
        PolicyFields & {
          keys?: DesyncKey[];
          groups?: DesyncGroup[];
          strategyMode?: "auto" | "manual";
          strategy?: string;
          strategyInfo?: StrategyEntry;
        }
      >(`/tunnels/${encodeURIComponent(id)}/desync`, {
        quiet: true,
        signal: AbortSignal.timeout(STATE_TIMEOUT_MS),
      });
      if (this.#desyncBusy.get(id) !== token) return;
      this.desyncRows[id] = normalizeDesyncRows(answer?.keys ?? []);
      this.desyncGroups[id] = answer?.groups ?? [];
      const policy = normalizePolicyFields(answer);
      if (Object.keys(policy).length > 0) this.desyncPolicy[id] = policy;
      else delete this.desyncPolicy[id];
      this.desyncStale[id] = false;
    } catch (error) {
      if (this.#desyncBusy.get(id) !== token) return;
      if (error instanceof HttpError && (error.status === 404 || error.status === 409)) {
        this.desyncRows[id] = [];
        this.desyncGroups[id] = [];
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
    if (this.desyncClearing[id]) return false;
    this.desyncClearing[id] = true;
    delete this.desyncClearError[id];
    /* Drop an in-flight memory poll so stale rows cannot replace the table before the answer. */
    this.stopDesync(id);
    try {
      /* No success/table-clear before the server confirms the durable clear (204). */
      await fetcher.post(`/tunnels/${encodeURIComponent(id)}/desync/clear`, {}, { quiet: true });
    } catch (error) {
      this.#reportClearFailure(id, error);
      return false;
    } finally {
      delete this.desyncClearing[id];
    }
    this.desyncRows[id] = [];
    this.desyncGroups[id] = (this.desyncGroups[id] ?? []).map((group) => ({ ...group, keys: [] }));
    return true;
  }

  #reportClearFailure(id: string, error: unknown): void {
    const status = error instanceof HttpError ? error.status : 0;
    if (error instanceof HttpError && (status === 404 || status === 409)) {
      toast.warning(t("This tunnel is no longer a desync tunnel"));
      return;
    }
    const body = parseClearErrorBody(error);
    if (body && typeof body.durabilityUnknown === "boolean") {
      const message =
        typeof body.error === "string" && body.error !== "" ? body.error : t("Request failed");
      this.desyncClearError[id] = { message, durabilityUnknown: body.durabilityUnknown };
      toast.error(message);
      return;
    }
    if (error instanceof HttpError && status === 503) {
      const busy = error.message.includes("starting or stopping");
      toast.warning(
        t(
          busy
            ? "The tunnel is starting or stopping, try again"
            : "Tunnels are not running, try again later",
        ),
      );
    } else {
      toast.error(t("Request failed"));
    }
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
    if (!this.saving && this.strategyBlocked) {
      this.revealStrategyProblem();
      return;
    }
    if (!this.canSave) return;
    this.saving = true;
    this.fieldError = null;
    for (const tn of this.data) {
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
      this.fieldError = fieldRefusal(error);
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

  pollState = async (): Promise<void> => {
    const seq = ++this.#seq;
    try {
      const answer = await fetcher.get<{ tunnels?: TunnelState[] }>("/tunnels/state", {
        quiet: true,
        signal: AbortSignal.timeout(STATE_TIMEOUT_MS),
      });
      if (seq <= this.#taken) return;
      this.#taken = seq;
      this.states = answer?.tunnels ?? [];
      this.statesAt = performance.now();
      this.#followSwitches();
      if (this.#pollFailing) console.info("Tunnel state polls answer again");
      this.#pollFailing = false;
    } catch (error) {
      if (!this.#pollFailing) {
        console.error(
          "Failed to poll tunnel state:",
          error instanceof Error ? error.name : "error",
        );
      }
      this.#pollFailing = true;
    }
  };

  onVisibility = () => {
    if (!this.#active) return;
    if (document.visibilityState === "visible") {
      void this.pollState();
      this.#arm();
    } else {
      this.#disarm();
    }
  };

  #arm() {
    this.#disarm();
    this.#timer = setInterval(() => void this.pollState(), STATE_POLL_MS);
    this.polling = true;
  }

  #disarm() {
    if (this.#timer !== null) clearInterval(this.#timer);
    this.#timer = null;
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
    if (document.visibilityState === "visible") this.#arm();
    const first = document.visibilityState === "visible" ? this.pollState() : Promise.resolve();
    const headers =
      this.headerDefaults.length === 0 ? this.loadHeaderDefaults() : Promise.resolve();
    const strategies =
      !this.strategiesLoaded && !this.strategiesError ? this.loadStrategies() : Promise.resolve();
    if (!this.loaded && !this.dirty) await this.load();
    await Promise.all([first, headers, strategies]);
  }

  handleSaveShortcut = (event: KeyboardEvent) => {
    if (!this.#active) return;
    if (
      (event.ctrlKey || event.metaKey) &&
      event.key.toLowerCase() === "s" &&
      (this.canSave || this.deviceBlocked || this.strategyBlocked)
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
