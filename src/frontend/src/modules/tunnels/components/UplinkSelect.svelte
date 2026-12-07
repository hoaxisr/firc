<script lang="ts">
  import Select from "../../../components/ui/Select.svelte";
  import { interfaces } from "../../../data/interfaces.svelte";
  import { locale, t } from "../../../data/locale.svelte";

  import type { Tunnel } from "../../../types";
  import { parseUplink, UPLINK_MORE, uplinkOptions, uplinkValue } from "../tunnel-editor";
  import type { ClientTunnel } from "../tunnels-data";

  let {
    tunnel = $bindable(),
    tunnels,
    fallback = false,
  }: { tunnel: ClientTunnel; tunnels: Tunnel[]; fallback?: boolean } = $props();

  let opened = $state<boolean | null>(null);
  const options = $derived(
    uplinkOptions(tunnel, tunnels, interfaces.list, t, {
      opened,
      locale: locale.current,
      fallback,
      onToggle: () => (opened = !options.find((o) => o.value === UPLINK_MORE)?.expanded),
    }),
  );
</script>

<Select
  ariaLabel={t(fallback ? "Fallback tunnel" : "Way out to the internet")}
  {options}
  bind:selected={
    () => (fallback ? tunnel.desyncFallback || "@none" : uplinkValue(tunnel.uplink)),
    (v: string) => {
      if (!v || v === UPLINK_MORE) return;
      if (fallback) tunnel.desyncFallback = v === "@none" ? undefined : v;
      else tunnel.uplink = parseUplink(v);
    }
  }
/>
