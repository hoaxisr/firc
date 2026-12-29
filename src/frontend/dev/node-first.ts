export const SWITCH_MS = 3000;
export const SILENT_NODE = "Office-2";
export const SKIPPED_NODE = "Reborn VPN-2";
export const SKIP_REASON = "unsupported transport: kcp";

export const NODE_INFO: Record<string, Record<string, unknown>> = {
  A: {
    host: "de1.example.net",
    port: 443,
    proto: "vless",
    transport: "tcp",
    security: "reality",
    sni: "www.example.org",
    fp: "chrome",
    flow: "xtls-rprx-vision",
  },
  "Provider-1": {
    host: "nl2.example.net",
    port: 443,
    proto: "vless",
    transport: "xhttp",
    mode: "stream-one",
    path: "/api/v2",
    hostHeader: "cdn.example.net",
    security: "reality",
    sni: "www.example.org",
    fp: "firefox",
  },
  "Provider-2": {
    host: "ws.example.com",
    port: 8443,
    proto: "vless",
    transport: "ws",
    path: "/ws/•••",
    hostHeader: "edge.example.com",
    security: "tls",
    sni: "edge.example.com",
    alpn: "http/1.1",
    fp: "chrome",
    insecure: true,
  },
  "Reborn VPN-1": {
    host: "2001:db8::10",
    port: 443,
    proto: "vless",
    transport: "grpc",
    mode: "multi",
    service: "tunnel",
    security: "tls",
    sni: "grpc.example.org",
    alpn: "h2",
  },
  "Office-1": {
    host: "fi.example.net",
    port: 8443,
    proto: "hysteria2",
    security: "tls",
    sni: "fi.example.net",
    alpn: "h3",
    obfs: "salamander",
    ports: "20000-30000",
  },
  "Office-2": {
    host: "se.example.net",
    port: 443,
    proto: "trusttunnel",
    security: "tls",
    sni: "se.example.net",
  },
};

export type MockSwitch = { key: string; prev: string; at: number; silent: boolean };

type MockTunnel = {
  enable?: boolean;
  desync?: boolean;
  select?: string;
  order?: string[];
  exclude?: string[];
};

const nameOf = (key: string) => key.slice(key.indexOf(":") + 1);

export function nodeFirst(
  tn: MockTunnel | undefined,
  key: string,
  keys: string[],
  current: string,
  now: number,
): { status: number; body: Record<string, unknown>; started?: MockSwitch } {
  const refused = (code: string, error: string) => ({ status: 400, body: { error, code } });
  if (!tn) return { status: 404, body: { error: "no tunnel with this id" } };
  if (tn.desync) return refused("desync", "a desync tunnel has no nodes");
  if (tn.enable === false) return refused("off", "the tunnel is off");
  if (tn.select === "latency") return refused("latency", "the tunnel selects by latency");
  if (!keys.includes(key)) return refused("unknown", "no such node");
  if ((tn.exclude ?? []).includes(key)) return refused("excluded", "the node is excluded");
  if (nameOf(key) === SKIPPED_NODE) return refused("skipped", SKIP_REASON);
  const order = [key, ...(tn.order ?? []).filter((k) => k !== key)];
  if (key === current) return { status: 200, body: { order, active: true } };
  return {
    status: 200,
    body: { order, active: false },
    started: { key, prev: current, at: now + SWITCH_MS, silent: nameOf(key) === SILENT_NODE },
  };
}

export function activeNode(sw: MockSwitch | undefined, first: string, now: number): string {
  if (!sw) return first;
  return sw.silent || now < sw.at ? sw.prev : sw.key;
}

export function switchCheck(
  sw: MockSwitch | undefined,
  key: string,
  now: number,
): Record<string, unknown> | null | undefined {
  if (!sw || sw.key !== key) return undefined;
  if (now < sw.at) return null;
  const at = Math.floor(sw.at / 1000);
  const ageS = Math.max(0, Math.floor(now / 1000) - at);
  return sw.silent
    ? {
        ok: false,
        handshakeMs: null,
        firstByteMs: null,
        at,
        ageS,
        why: "no answer",
        code: "probe_timeout",
      }
    : { ok: true, handshakeMs: 41, firstByteMs: 88, at, ageS };
}
