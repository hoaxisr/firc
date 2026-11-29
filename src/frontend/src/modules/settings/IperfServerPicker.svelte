<script lang="ts">
  import Select from "../../components/ui/Select.svelte";
  import { t } from "../../data/locale.svelte";
  import { settings } from "./settings.svelte";

  import { IPERF_HOST, IPERF_PORT, IPERF_SERVERS, iperfPreset } from "./iperf-servers";
  import { sameValue } from "./settings";

  const OWN = "own";
  const host = $derived(settings.draft[IPERF_HOST]);
  const port = $derived(settings.draft[IPERF_PORT]);
  const preset = $derived(iperfPreset(host, port));
  let own = $state(false);
  const showOwn = $derived(own || preset < 0);
  const changed = (key: string) =>
    sameValue(settings.saved[key], settings.draft[key]) ? "" : "changed-live";
  const invalid = (key: string) => settings.fieldError?.field === key;

  const options = $derived([
    ...IPERF_SERVERS.map((s, i) => ({
      value: String(i),
      label: s.label(),
      description: s.port === 5201 ? s.host : `${s.host}:${s.port}`,
      mono: true,
    })),
    { value: OWN, label: t("Own server") },
  ]);

  function pick(v: string) {
    if (v === OWN) {
      own = true;
      return;
    }
    const s = IPERF_SERVERS[Number(v)];
    if (!s) return;
    own = false;
    settings.draft[IPERF_HOST] = s.host;
    settings.draft[IPERF_PORT] = s.port;
  }
</script>

<div class="iperf-picker">
  <Select
    {options}
    selected={showOwn ? OWN : String(preset)}
    onValueChange={pick}
    ariaLabel={t("iperf3 server")}
    showSelectedDescription={false}
    class="iperf-select {changed(IPERF_HOST)} {changed(IPERF_PORT)}"
  />
  {#if showOwn}
    <span class="own">
      <input
        type="text"
        aria-label={t("iperf3 server address")}
        placeholder="iperf.example.net"
        autocomplete="off"
        spellcheck="false"
        class={changed(IPERF_HOST)}
        class:invalid={invalid(IPERF_HOST)}
        aria-invalid={invalid(IPERF_HOST)}
        bind:value={settings.draft[IPERF_HOST]}
      />
      <input
        type="number"
        min="1"
        max="65535"
        aria-label={t("iperf3 server port")}
        class="port {changed(IPERF_PORT)}"
        class:invalid={invalid(IPERF_PORT)}
        aria-invalid={invalid(IPERF_PORT)}
        bind:value={settings.draft[IPERF_PORT]}
      />
    </span>
  {/if}
</div>

<style>
  .iperf-picker {
    display: flex;
    flex-direction: column;
    gap: 6px;
    width: 100%;
    min-width: 0;
  }
  .own {
    display: flex;
    gap: 8px;
    min-width: 0;
  }
  input {
    flex: 1;
    min-width: 0;
    padding: 6px 10px;
    border-radius: 8px;
    background: var(--bg-light);
    border: 1px solid var(--bg-light);
    color: var(--text);
    font: inherit;
    box-sizing: border-box;
  }
  input.port {
    flex: none;
    width: 5.5rem;
  }
  input.changed-live {
    background: var(--bg-dark);
    border-color: var(--accent);
  }
  input.invalid {
    border-color: var(--danger);
  }
  .iperf-picker :global(.iperf-select),
  .iperf-picker :global(.iperf-select [data-select-root]) {
    width: 100%;
    max-width: 100%;
  }
  .iperf-picker :global(.iperf-select [data-select-trigger]) {
    width: 100%;
    height: 2.25rem;
    padding: 0 10px;
    border-radius: 8px;
    background: var(--bg-light);
    border: 1px solid var(--bg-light);
    box-sizing: border-box;
  }
  .iperf-picker :global(.iperf-select [data-select-trigger] > .selected) {
    width: 100%;
    justify-content: space-between;
  }
  .iperf-picker :global(.iperf-select .selected-value) {
    padding-left: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .iperf-picker :global(.iperf-select.changed-live [data-select-trigger]) {
    background: var(--bg-dark);
    border-color: var(--accent);
  }
</style>
