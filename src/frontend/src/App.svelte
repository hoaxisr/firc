<script lang="ts">
  import { untrack } from "svelte";

  import "./app.css";

  import AuthPage from "./components/AuthPage.svelte";
  import AppLayout from "./components/layout/AppLayout.svelte";
  import { token } from "./data/auth.svelte";
  import { dnsProxy, loadDnsProxy } from "./data/dns-proxy.svelte";
  import { fetchInterfaces } from "./data/interfaces.svelte";
  import TooltipLayer from "./lib/tooltip/TooltipLayer.svelte";
  import { rereadSettings } from "./modules/settings/settings.svelte";
  import { loadUpdate } from "./modules/settings/update.svelte";

  import { changes, followChanges } from "./data/changes";
  import { dnsPollMs } from "./modules/settings/dns-proxy";
  import { UPDATE_POLL_MS } from "./modules/settings/update";

  $effect(() => {
    if (token.current) {
      fetchInterfaces();
    }
  });

  $effect(() => {
    if (!token.current) return;
    void loadUpdate();
    const timer = setInterval(() => void loadUpdate(), UPDATE_POLL_MS);
    return () => clearInterval(timer);
  });

  $effect(() => {
    if (token.current) return untrack(followChanges);
  });

  $effect(() => {
    if (!token.current) return;
    return untrack(() =>
      changes.watch({
        part: "settings",
        read: loadDnsProxy,
        first: true,
        pollMs: () => dnsPollMs(dnsProxy.state),
      }),
    );
  });

  $effect(() => {
    if (token.current)
      return untrack(() => changes.watch({ part: "settings", read: rereadSettings }));
  });
</script>

{#if !token.current}
  <AuthPage />
{:else}
  <AppLayout />
{/if}

<TooltipLayer />
