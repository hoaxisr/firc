import type {
  Tunnel,
  TunnelNodeInfo,
  TunnelNodeState,
  TunnelPreviewRow,
  TunnelState,
} from "../../types";
import { HttpError } from "../../utils/fetcher";
import { agoText } from "./tunnel-editor";

type T = (key: string) => string;

export type NodeLook = { dot: "" | "green" | "red" | "grey"; text: string };

export function nodeLook(
  row: TunnelPreviewRow,
  excluded: boolean,
  live: TunnelNodeState | undefined,
  now: number,
  t: T,
): NodeLook {
  if (excluded) return { dot: "", text: t("excluded by hand") };
  if (row.skipReason) return { dot: "red", text: row.skipReason };
  if (row.overCap) return { dot: "", text: t("past the 256-node cap") };
  switch (live?.state) {
    case "active":
      return { dot: "green", text: t("active") };
    case "down":
      return {
        dot: "red",
        text:
          live.since > 0
            ? t("not answering · {ago}").replace("{ago}", () => agoText(now, live.since, t))
            : t("not answering"),
      };
    case "reserve":
      return { dot: "grey", text: t("in reserve") };
    default:
      return { dot: "", text: "" };
  }
}

export type NodeFact = { label: string; value: string };

const TRANSPORTS: Record<string, string> = {
  tcp: "TCP",
  ws: "WebSocket",
  grpc: "gRPC",
  xhttp: "XHTTP",
  httpupgrade: "HTTPUpgrade",
};

function address(info: TunnelNodeInfo, t: T): string {
  const host = info.host.includes(":") ? `[${info.host}]` : info.host;
  const main = info.port ? `${host}:${info.port}` : host;
  if (!info.ports) return main;
  return t("{address}, port hopping {ports}")
    .replace("{address}", () => main)
    .replace("{ports}", () => info.ports ?? "");
}

const PROTOCOLS: Record<string, string> = {
  vless: "VLESS",
  hysteria2: "Hysteria2",
  trusttunnel: "TrustTunnel",
};

function security(value: TunnelNodeInfo["security"], t: T): string {
  if (value === "reality") return "REALITY";
  if (value === "tls") return "TLS";
  return value === "none" ? t("none") : "";
}

export function nodeFacts(info: TunnelNodeInfo, t: T): NodeFact[] {
  const transport = info.transport
    ? [TRANSPORTS[info.transport] ?? info.transport, info.mode].filter(Boolean).join(", ")
    : "";
  const facts: [string, string | undefined][] = [
    [t("Address"), address(info, t)],
    [t("Protocol"), PROTOCOLS[info.proto] ?? info.proto],
    [t("Transport"), transport],
    [t("Path"), info.path],
    [t("Host"), info.hostHeader],
    [t("Service"), info.service],
    [t("Security"), security(info.security, t)],
    [t("SNI"), info.sni],
    [t("ALPN"), info.alpn],
    [t("Fingerprint"), info.fp],
    [t("Flow"), info.flow],
    [t("Obfuscation"), info.obfs],
  ];
  return facts.flatMap(([label, value]) => (value ? [{ label, value }] : []));
}

function firstKey(saved: Tunnel, nodes: TunnelNodeState[]): string | undefined {
  const known = new Set(nodes.map((n) => n.key));
  return saved.order.find((key) => known.has(key)) ?? nodes[0]?.key;
}

export function switchGate(
  saved: Tunnel | undefined,
  state: TunnelState | undefined,
  polled: boolean,
  row: TunnelPreviewRow,
  draftExcluded: boolean,
  t: T,
): string | null {
  if (!saved) return t("Save the tunnel first");
  if (!polled) return null;
  if (!saved.enable) return t("The tunnel is off");
  if (saved.select === "latency") return t("The tunnel picks its nodes by latency itself");
  if (draftExcluded || saved.exclude.includes(row.key)) return t("The node is excluded");
  if (row.skipReason) return t("The tunnel cannot use this node");
  if (row.overCap) return t("Past the 256-node cap: the tunnel does not use this node");
  const nodes = state?.nodes ?? [];
  const live = nodes.find((n) => n.key === row.key);
  if (!live) return t("The node is not in the saved tunnel yet: save the tunnel first");
  if (live.state === "active" && firstKey(saved, nodes) === row.key)
    return t("The tunnel already works through this node");
  return "";
}

export function switchedOrder(
  draft: readonly string[],
  saved: readonly string[],
  answer: readonly string[],
  key: string,
): string[] {
  const same = draft.length === saved.length && draft.every((k, i) => k === saved[i]);
  return same ? [...answer] : [key, ...draft.filter((k) => k !== key)];
}

export function switchOutcome(
  live: TunnelNodeState | undefined,
  fresh: boolean,
): "active" | "failed" | null {
  if (!fresh) return null;
  if (live?.state === "active") return "active";
  if (live?.hand && !live.hand.ok) return "failed";
  return null;
}

export function switchFailure(code: string | undefined, t: T): string {
  if (code === "dns")
    return t("The node's domain does not resolve. The tunnel stayed on the previous node");
  if (code === "service")
    return t(
      "The node answers but does not pass the group's service check. The tunnel stayed on the previous node",
    );
  return t("The node does not answer. The tunnel stayed on the previous node");
}

export const SWITCH_WAIT_MS = 20000;

export function switchWait(
  now: number,
  started: number,
  statesAt: number,
  wait = SWITCH_WAIT_MS,
): "wait" | "node" | "router" {
  if (statesAt >= started + wait) return "node";
  if (now - Math.max(statesAt, started) >= wait) return "router";
  return "wait";
}

export function switchRefusal(error: unknown, t: T): string {
  if (!(error instanceof HttpError)) return t("The router could not switch the node");
  let code = "";
  try {
    code = String((JSON.parse(error.message) as { code?: string }).code ?? "");
  } catch {
    code = "";
  }
  if (error.status === 400) {
    switch (code) {
      case "unknown":
        return t("The node is not in the saved tunnel yet: save the tunnel first");
      case "excluded":
        return t("The node is excluded");
      case "skipped":
        return t("The tunnel cannot use this node");
      case "latency":
        return t("The tunnel picks its nodes by latency itself");
      case "off":
        return t("The tunnel is off");
      case "desync":
        return t("A desync tunnel has no nodes");
      case "full":
        return t("Past the 256-node cap: the tunnel does not use this node");
    }
  }
  if (error.status === 409 && code === "down") return t("The tunnel is not running now");
  return t("The router could not switch the node");
}
