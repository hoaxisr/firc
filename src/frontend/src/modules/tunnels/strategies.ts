import type {
  PolicyFields,
  PolicyState,
  StrategyApplyState,
  StrategyEngine,
  StrategyEntry,
  StrategyMode,
  StrategyProtocol,
  Tunnel,
  TunnelState,
} from "../../types";

type T = (key: string) => string;

export type StrategyOption = {
  value: string;
  label: string;
  description?: string;
  disabled?: boolean;
  hint?: string;
  tag?: string;
  subline?: string;
  missing?: boolean;
};

export type StrategyProblem = { field: "strategy" | "strategyMode"; error: string };

export type StrategyFallback = { configured: boolean; label: string };
export type StrategyProtocolLines = { tcp: string; udp: string };
export type StrategyDraftState = "not_saved_yet" | "not_saved" | "saved";

export type StrategyTunnelLike = Pick<Tunnel, "desync" | "strategyMode" | "strategy">;
export type StrategySavedLike = Pick<Tunnel, "strategyMode" | "strategy">;
export type StrategyDraftLike = Pick<Tunnel, "strategyMode" | "strategy">;
export type StrategyLiveLike = Pick<
  TunnelState,
  "status" | "appliedStrategyMode" | "appliedStrategy" | "strategyApplyState" | "why"
>;

export const STRATEGY_ID_RE = /^(d1|d2):[0-9a-f]{64}$/;

/*
 * PR-6: both engines are statically selectable. This is only a build/engine guard;
 * runtime availability still comes from /state strategyApplyState + why verbatim.
 */
export const SELECTABLE_ENGINES: ReadonlySet<StrategyEngine> = new Set(["desync1", "desync2"]);

const PROTOCOL_ORDER: readonly StrategyProtocol[] = ["tcp", "quic", "udp"];
const PROTOCOL_LABEL: Record<StrategyProtocol, string> = {
  tcp: "TCP",
  quic: "QUIC",
  udp: "UDP",
};

export function findStrategy(
  entries: readonly StrategyEntry[],
  id: string | undefined,
): StrategyEntry | undefined {
  if (!id) return undefined;
  return entries.find((entry) => entry.id === id);
}

/* Static build compatibility + PR-3 engine guard only. Runtime availability belongs to /state + why. */
export function strategySelectable(entry: StrategyEntry): boolean {
  return entry.valid && entry.compatible && SELECTABLE_ENGINES.has(entry.engine);
}

export function strategyDisabledReason(entry: StrategyEntry, t: T): string {
  if (!entry.compatible) return entry.unavailableReason || t("The strategy is unavailable");
  if (!entry.valid) return entry.unavailableReason || t("The strategy is unavailable");
  if (!SELECTABLE_ENGINES.has(entry.engine)) {
    return entry.unavailableReason || t("This engine is not available in this version");
  }
  return "";
}

export function protocolsText(protocols: readonly StrategyProtocol[]): string {
  const present = new Set(protocols);
  return PROTOCOL_ORDER.filter((proto) => present.has(proto))
    .map((proto) => PROTOCOL_LABEL[proto])
    .join(" · ");
}

export function strategyOptions(
  entries: readonly StrategyEntry[],
  selectedId: string | undefined,
  catalogLoaded: boolean,
  t: T,
): StrategyOption[] {
  const options: StrategyOption[] = entries.map((entry) => {
    const selectable = strategySelectable(entry);
    const reason = selectable ? "" : strategyDisabledReason(entry, t);
    const parts = [protocolsText(entry.protocols), ...entry.tags.map((tag) => `#${tag}`)];
    if (!selectable) {
      parts.push(t("Unavailable: {reason}").replace("{reason}", () => reason));
    }
    return {
      value: entry.id,
      label: entry.name,
      description: entry.description || undefined,
      tag: entry.engine === "desync2" ? "Desync2" : "Desync1",
      subline: parts.filter(Boolean).join(" · "),
      disabled: !selectable,
      hint: !selectable ? reason : undefined,
    };
  });
  if (catalogLoaded && selectedId && !entries.some((entry) => entry.id === selectedId)) {
    options.push({
      value: selectedId,
      label: selectedId,
      description: t("This strategy is not in the catalog"),
      missing: true,
      disabled: true,
    });
  }
  return options;
}

export function strategyProblem(
  tunnel: StrategyTunnelLike,
  entries: readonly StrategyEntry[],
  catalogLoaded: boolean,
  t: T,
): StrategyProblem | null {
  if (!tunnel.desync || (tunnel.strategyMode ?? "auto") !== "manual") return null;
  const id = tunnel.strategy ?? "";
  if (!id) return { field: "strategy", error: t("Choose a strategy") };
  if (!catalogLoaded) return null;
  if (!STRATEGY_ID_RE.test(id)) {
    return { field: "strategy", error: t("This strategy is not in the catalog") };
  }
  const entry = findStrategy(entries, id);
  if (!entry) return { field: "strategy", error: t("This strategy is not in the catalog") };
  if (!strategySelectable(entry)) {
    return { field: "strategy", error: strategyDisabledReason(entry, t) };
  }
  return null;
}

export function manualProtocolLines(
  entry: StrategyEntry | null | undefined,
  fallback: StrategyFallback,
  t: T,
): StrategyProtocolLines | null {
  if (!entry || !strategySelectable(entry)) return null;
  const protocols = new Set(entry.protocols);
  const strategy = entry.name;
  const fallbackLine = (proto: "TCP" | "UDP") =>
    fallback.configured
      ? t("{proto}: fallback {target}")
          .replace("{proto}", () => proto)
          .replace("{target}", () => fallback.label)
      : t("{proto}: refused").replace("{proto}", () => proto);
  const tcp = protocols.has("tcp")
    ? t("{proto}: {strategy}")
        .replace("{proto}", () => "TCP")
        .replace("{strategy}", () => strategy)
    : fallbackLine("TCP");
  let udp: string;
  if (protocols.has("udp")) {
    udp = t("{proto}: {strategy}")
      .replace("{proto}", () => "UDP")
      .replace("{strategy}", () => strategy);
  } else if (protocols.has("quic")) {
    const quicOnly = t("UDP: QUIC only — {strategy}").replace("{strategy}", () => strategy);
    const other = fallback.configured
      ? t("other UDP: fallback {target}").replace("{target}", () => fallback.label)
      : t("other UDP: refused");
    udp = `${quicOnly}; ${other}`;
  } else {
    udp = fallbackLine("UDP");
  }
  return { tcp, udp };
}

export function strategyNameOf(entries: readonly StrategyEntry[], id: string | undefined): string {
  if (!id) return "";
  return findStrategy(entries, id)?.name || id;
}

export function draftModeOf(tunnel: StrategyDraftLike): StrategyMode {
  return tunnel.strategyMode === "manual" ? "manual" : "auto";
}

export function savedModeOf(saved: StrategySavedLike | null | undefined): StrategyMode | null {
  if (!saved) return null;
  return saved.strategyMode === "manual" ? "manual" : "auto";
}

export function draftChangedOf(
  tunnel: StrategyDraftLike,
  saved: StrategySavedLike | null | undefined,
): boolean {
  if (!saved) return true;
  const draftMode = draftModeOf(tunnel);
  const savedMode = savedModeOf(saved) ?? "auto";
  if (draftMode !== savedMode) return true;
  return draftMode === "manual" && (tunnel.strategy ?? "") !== (saved.strategy ?? "");
}

export function draftStateOf(
  tunnel: StrategyDraftLike,
  saved: StrategySavedLike | null | undefined,
): StrategyDraftState {
  if (!saved) return "not_saved_yet";
  return draftChangedOf(tunnel, saved) ? "not_saved" : "saved";
}

export function appliedMatchesSavedOf(
  saved: StrategySavedLike | null | undefined,
  live: Pick<TunnelState, "appliedStrategyMode" | "appliedStrategy"> | null | undefined,
): boolean {
  if (!saved || !live) return false;
  const savedMode = savedModeOf(saved) ?? "auto";
  const appliedMode = live.appliedStrategyMode ?? null;
  if (appliedMode !== savedMode) return false;
  if (savedMode === "auto") return true;
  return (live.appliedStrategy ?? "") === (saved.strategy ?? "");
}

export function showMemoryOf(
  draft: Pick<Tunnel, "strategyMode">,
  saved: Pick<Tunnel, "strategyMode"> | null | undefined,
  live: Pick<TunnelState, "appliedStrategyMode"> | null | undefined,
): boolean {
  const draftMode = draftModeOf(draft);
  const savedMode = savedModeOf(saved) ?? "auto";
  const appliedMode = live?.appliedStrategyMode ?? null;
  return draftMode === "auto" && savedMode !== "manual" && appliedMode !== "manual";
}

/*
 * The five protocol states come from /state. The legacy fallback only covers old stubs without
 * strategyApplyState and never treats the saved configuration as applied.
 */
export function strategyApplyStateOf(
  live: StrategyLiveLike | null | undefined,
): StrategyApplyState | null {
  if (!live) return null;
  const raw = live.strategyApplyState;
  if (raw) {
    if (raw === "applied" && (live.status !== "up" || !live.appliedStrategyMode)) {
      if (live.status === "off") return "off";
      if (live.status === "bad_config") return "error";
      if (live.status === "up") return "not_applied";
      return "pending";
    }
    return raw;
  }
  if (live.status === "off") return "off";
  if (live.status === "bad_config") return "error";
  if (
    live.status === "starting" ||
    live.status === "backoff" ||
    live.status === "waiting" ||
    live.status === "no_node"
  ) {
    return "pending";
  }
  return null;
}

export function applyChipText(state: StrategyApplyState, t: T): string {
  switch (state) {
    case "applied":
      return t("Applied");
    case "pending":
      return t("Pending");
    case "not_applied":
      return t("Saved but not applied");
    case "error":
      return t("Not applied");
    case "off":
      return t("Off");
  }
}

/* Server why is shown verbatim next to a failed or mismatched state; never translated or recomputed. */
export function appliedWhyOf(live: StrategyLiveLike | null | undefined): string {
  if (!live) return "";
  const why = live.why ?? "";
  if (!why) return "";
  const state = strategyApplyStateOf(live);
  return state === "error" || state === "not_applied" ? why : "";
}

/* Approved optional policy status fields. Old responses without them normalize to {}. */
export type PolicyStatus = {
  state: PolicyState | null;
  error: string;
  durableGen: number | null;
  failed: boolean;
};

export type PolicyStatusLike = PolicyFields | null | undefined;

export function normalizePolicyFields(raw: unknown): PolicyFields {
  if (!raw || typeof raw !== "object") return {};
  const source = raw as Record<string, unknown>;
  const out: PolicyFields = {};
  if (
    source.policyState === "active" ||
    source.policyState === "error" ||
    source.policyState === "manual"
  ) {
    out.policyState = source.policyState;
  }
  if (typeof source.policyError === "string" && source.policyError !== "") {
    out.policyError = source.policyError;
  }
  if (typeof source.policyDurableGen === "number" && Number.isFinite(source.policyDurableGen)) {
    out.policyDurableGen = source.policyDurableGen;
  }
  return out;
}

/*
 * /state is the primary source for the policy state/error; the optional /desync top-level
 * copy only fills in when /state carries none, so a stale fallback never overrides /state.
 * The durable generation counter falls back independently when /state omits it.
 */
export function policyStatusOf(live: PolicyStatusLike, fallback?: PolicyStatusLike): PolicyStatus {
  const liveFields = normalizePolicyFields(live);
  const fallbackFields = normalizePolicyFields(fallback);
  const liveHasStatus =
    liveFields.policyState !== undefined || liveFields.policyError !== undefined;
  const statusFields = liveHasStatus ? liveFields : fallbackFields;
  const state = statusFields.policyState ?? null;
  const error = statusFields.policyError ?? "";
  return {
    state,
    error,
    durableGen: liveFields.policyDurableGen ?? fallbackFields.policyDurableGen ?? null,
    failed: state === "error" || error !== "",
  };
}

/* Server policy text is shown verbatim; the generic label only covers a bare error state. */
export function policyErrorText(status: PolicyStatus, t: T): string {
  if (!status.failed) return "";
  return status.error || t("Configuration error");
}
