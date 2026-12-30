<script lang="ts">
  import Switch from "../../../components/ui/Switch.svelte";
  import { t } from "../../../data/locale.svelte";

  import { routerName } from "../tunnel-editor";
  import type { ClientTunnel } from "../tunnels-data";

  let { tunnel = $bindable() }: { tunnel: ClientTunnel } = $props();
</script>

{#if routerName(tunnel.device)}
  <div class="row" data-opkg-health>
    <div class="label">
      <div class="name">{t("Consider OpkgTun node health")}</div>
      <div class="hint">
        {t(
          "If no tunnel nodes answer, mark OpkgTun unavailable so Keenetic connection policies can fail over. Checks inside the tunnel are not affected.",
        )}
      </div>
    </div>
    <div class="controls">
      <Switch
        aria-label={t("Consider OpkgTun node health")}
        disabled={!tunnel.routerPolicies || !!tunnel.desync}
        checked={tunnel.opkgHealth ?? true}
        onCheckedChange={(v: boolean) => (tunnel.opkgHealth = v)}
      />
    </div>
  </div>
{/if}
