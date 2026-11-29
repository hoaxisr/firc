import { t } from "../../data/locale.svelte";

/* Public iperf3 servers that answered a TCP test in both directions on 2026-11-29; AWG Manager's list, less the ones
 * that no longer resolve, refused the control channel, were always busy or held a test to 1 Mbit/s. */
export const IPERF_SERVERS: { label: () => string; host: string; port: number }[] = [
  { label: () => t("Moscow, RU (Hostkey)"), host: "speedtest.hostkey.ru", port: 5201 },
  { label: () => t("Moscow, RU (MTS)"), host: "mskst.st.mtsws.net", port: 3333 },
  { label: () => t("Helsinki, FI (Hostkey)"), host: "spd-fisrv.hostkey.com", port: 5201 },
  { label: () => t("Stockholm, SE (Kamel)"), host: "speedtest.kamel.network", port: 5201 },
  { label: () => t("Copenhagen, DK (Hiper)"), host: "speedtest.hiper.dk", port: 5201 },
  {
    label: () => t("Amsterdam, NL (Leaseweb)"),
    host: "speedtest.ams1.nl.leaseweb.net",
    port: 5201,
  },
  { label: () => t("London, UK (Leaseweb)"), host: "speedtest.lon1.uk.leaseweb.net", port: 5201 },
  { label: () => t("Paris, FR (MilkyWan)"), host: "speedtest.milkywan.fr", port: 9200 },
  {
    label: () => t("Frankfurt, DE (Leaseweb)"),
    host: "speedtest.fra1.de.leaseweb.net",
    port: 5201,
  },
  { label: () => t("Zurich, CH (iWay)"), host: "speedtest.iway.ch", port: 5201 },
  { label: () => t("Italy (Aruba)"), host: "it1.speedtest.aruba.it", port: 5201 },
  { label: () => t("Reykjavik, IS (Hostkey)"), host: "spd-icsrv.hostkey.com", port: 5201 },
];

export const IPERF_HOST = "app.speedtest.host";
export const IPERF_PORT = "app.speedtest.port";

/* The index of the listed server host:port is, -1 for one of the person's own. */
export function iperfPreset(host: unknown, port: unknown): number {
  return IPERF_SERVERS.findIndex((s) => s.host === host && s.port === Number(port));
}
