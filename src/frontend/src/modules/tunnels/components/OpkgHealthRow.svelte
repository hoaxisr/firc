<script lang="ts">
  import Switch from "../../../components/ui/Switch.svelte";
  import { t } from "../../../data/locale.svelte";
  import type { TunnelsStore } from "../tunnels.svelte";

  import { opkgHealthDelayProblem } from "../tunnel-editor";
  import type { ClientTunnel } from "../tunnels-data";

  let { store, tunnel = $bindable() }: { store: TunnelsStore; tunnel: ClientTunnel } = $props();

  const blocked = $derived(!tunnel.routerPolicies || tunnel.desync);
  const delayDisabled = $derived(blocked || !tunnel.opkgHealth);
  const delayProblem = $derived(opkgHealthDelayProblem(tunnel, t));

  function clearDelayError() {
    if (store.refusalFor(tunnel.id)?.field === "opkgHealthDelay") store.fieldError = null;
  }

  $effect(() => {
    if (!delayProblem && tunnel.opkgHealthDelay != null) {
      store.validHealthDelays.set(tunnel, tunnel.opkgHealthDelay);
    } else if (delayDisabled) {
      tunnel.opkgHealthDelay =
        store.validHealthDelays.get(tunnel) ?? store.savedOf(tunnel.id)?.opkgHealthDelay ?? 30;
      clearDelayError();
    }
  });
</script>

<div class="row" data-opkg-health>
  <div class="label">
    <div class="name">{t("Consider OpkgTun node health")}</div>
    <div class="hint">
      {t(
        "If all nodes are unavailable, Keenetic stops using this tunnel in its routing policies. The tunnel becomes available again once at least one node has been active for 5 consecutive seconds.",
      )}
    </div>
  </div>
  <div class="controls">
    <Switch
      aria-label={t("Consider OpkgTun node health")}
      disabled={blocked}
      checked={tunnel.opkgHealth ?? false}
      onCheckedChange={(v: boolean) => (tunnel.opkgHealth = v)}
    />
  </div>
</div>
<div class="row" data-opkg-health-delay>
  <div class="label">
    <div class="name">{t("Allowed downtime for OpkgTun nodes")}</div>
    <div class="hint">
      {t(
        "How long to wait for at least one node to recover before treating the tunnel as unavailable to router policies. Set to 0 to act immediately.",
      )}
    </div>
    {#if delayProblem}
      <div class="hint bad">{delayProblem}</div>
    {/if}
  </div>
  <div class="controls">
    <input
      type="number"
      min="0"
      max="3600"
      step="1"
      required
      aria-label={t("Allowed downtime for OpkgTun nodes")}
      disabled={delayDisabled}
      class:invalid={Boolean(delayProblem)}
      aria-invalid={Boolean(delayProblem)}
      oninput={clearDelayError}
      bind:value={tunnel.opkgHealthDelay}
    />
    <span class="unit">{t("s")}</span>
  </div>
</div>

<style>
  input:disabled {
    cursor: not-allowed;
    opacity: 0.5;
  }
  :global([data-desync-connection]) input {
    width: 7rem;
    padding: 6px 10px;
    border-radius: 8px;
    background: var(--bg-light);
    border: 1px solid var(--bg-light);
    color: var(--text);
    font: inherit;
  }
  .unit {
    color: var(--text-2);
  }
</style>
