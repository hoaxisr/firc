<script lang="ts">
  import Button from "../../../components/ui/Button.svelte";
  import Select from "../../../components/ui/Select.svelte";
  import Tooltip from "../../../components/ui/Tooltip.svelte";
  import { t } from "../../../data/locale.svelte";
  import { ask } from "../../../utils/confirm.svelte";
  import { STATE_POLL_MS, type TunnelsStore } from "../tunnels.svelte";
  import AdvancedSection from "./AdvancedSection.svelte";
  import UplinkSelect from "./UplinkSelect.svelte";

  import { ChevronRight, Clear } from "../../../components/ui/icons";
  import type { DesyncKey, Tunnel } from "../../../types";
  import { groupedRows, rowVerdict } from "../desync";
  import { agoText } from "../tunnel-editor";
  import { plain, type ClientTunnel } from "../tunnels-data";

  let { store, tunnel = $bindable() }: { store: TunnelsStore; tunnel: ClientTunnel } = $props();

  const saved = $derived(store.isSaved(tunnel.id));
  const rows = $derived(store.desyncRows[tunnel.id] ?? []);
  const groups = $derived(store.desyncGroups[tunnel.id] ?? []);
  const sections = $derived(groupedRows(groups, rows));
  let expanded = $state<Record<string, boolean>>({});
  const tunnels = $derived(plain(store.data as Tunnel[]));
  const fallbackOptions = $derived([
    { value: "@none", label: t("No fallback") },
    ...tunnels
      .filter((tn) => tn.id !== tunnel.id && !tn.desync)
      .map((tn) => ({
        value: tn.id,
        label: tn.device,
        description: tn.description,
      })),
  ]);
  let now = $state(Date.now() / 1000);

  $effect(() => {
    const id = tunnel.id;
    if (!saved || !store.polling) return;
    void store.loadDesync(id);
    const timer = setInterval(() => {
      now = Date.now() / 1000;
      void store.loadDesync(id);
    }, STATE_POLL_MS);
    return () => {
      clearInterval(timer);
      store.desyncStale[id] = false;
    };
  });

  async function clear() {
    const ok = await ask({
      tone: "warn",
      title: t("Clear the memory of {device}?").replace("{device}", () => tunnel.device),
      message: t("The tunnel forgets the strategies it found and looks for them again."),
      confirm: t("Clear"),
    });
    if (ok) await store.clearDesync(tunnel.id);
  }
</script>

{#snippet memoryTable(entries: DesyncKey[])}
  {#if entries.length === 0}
    <div class="empty">{t("Nothing learned yet")}</div>
  {:else}
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{t("Name")}</th>
            <th>{t("Strategy")}</th>
            <th class="num">{t("Worked")}</th>
            <th class="num">{t("Failed")}</th>
            <th>{t("Changed")}</th>
          </tr>
        </thead>
        <tbody>
          {#each entries as row (row.proto + row.key)}
            <tr data-desync-row={row.key} data-desync-proto={row.proto}>
              <td class="key"
                >{row.key}{#if row.proto === "quic"}<span class="badge" data-desync-quic>QUIC</span
                  >{/if}</td
              >
              <td class:off={!row.fallback && (row.closed || row.wins === 0)} data-desync-verdict
                >{rowVerdict(row, t)}</td
              >
              <td class="num" data-label={t("Worked")}>{row.wins}</td>
              <td class="num" data-label={t("Failed")}>{row.losses}</td>
              <td class="ago">{t("{ago} ago").replace("{ago}", () => agoText(now, row.at, t))}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
{/snippet}

<section class="sec" data-desync-memory>
  <div class="sec-h">
    <span>{t("Strategy memory")}</span>
    <span class="count">{rows.length}</span>
    {#if store.desyncStale[tunnel.id]}
      <span class="stale" data-desync-stale>{t("Could not refresh")}</span>
    {/if}
    <span class="sp"></span>
    <Tooltip value={t(saved ? "Clear the memory" : "Save the tunnel first")}>
      <Button small aria-label={t("Clear the memory")} inactive={!saved} onclick={clear}>
        <Clear size={18} />
      </Button>
    </Tooltip>
  </div>
  <div class="hint intro">
    {t("The tunnel tries ways to get past blocking and keeps the one that worked for each name")}
  </div>
  {#if groups.length > 1}
    {#each sections as group (group.id)}
      <div class="memory-group" data-desync-group={group.id}>
        <button
          type="button"
          class="group-toggle"
          aria-expanded={expanded[group.id] ?? false}
          onclick={() => (expanded[group.id] = !expanded[group.id])}
        >
          <span class="chev" class:open={expanded[group.id]}><ChevronRight size={16} /></span>
          <span>{group.id ? group.name.trim() || t("untitled") : t("Other domains")}</span>
          <span class="count">{group.rows.length}</span>
        </button>
        {#if expanded[group.id]}
          {@render memoryTable(group.rows)}
        {/if}
      </div>
    {/each}
  {:else if rows.length === 0}
    <div class="empty" data-desync-empty>{t("Nothing learned yet")}</div>
  {:else}
    {@render memoryTable(rows)}
  {/if}
</section>

<section class="sec" data-desync-connection>
  <div class="sec-h">
    <span>{t("Connection")}</span>
  </div>
  <div class="row">
    <div class="label">
      <div class="name">{t("Way out to the internet")}</div>
      <div class="hint">{t("Where the tunnel's own connections go")}</div>
    </div>
    <div class="controls">
      <span class="field"><UplinkSelect bind:tunnel {tunnels} /></span>
    </div>
  </div>
  <div class="row">
    <div class="label">
      <div class="name">{t("Fallback tunnel")}</div>
      <div class="hint">{t("Use another tunnel while a working strategy is not known")}</div>
    </div>
    <div class="controls">
      <span class="field">
        <Select
          ariaLabel={t("Fallback tunnel")}
          options={fallbackOptions}
          bind:selected={
            () => tunnel.desyncFallback || "@none",
            (v: string) => {
              tunnel.desyncFallback = v === "@none" ? undefined : v;
            }
          }
        />
      </span>
    </div>
  </div>
  <AdvancedSection {store} bind:tunnel />
</section>

<style>
  .sec-h {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    padding: 8px 14px;
    font-weight: 600;
    font-size: 1.05rem;
    background: var(--bg-light);
  }
  .sp {
    flex: 1;
  }
  .count {
    font-variant-numeric: tabular-nums;
    opacity: 0.75;
  }
  .intro {
    padding: 10px 14px;
  }
  .empty {
    padding: 14px;
    color: var(--text-2);
    font-size: 0.9rem;
    border-top: 1px solid var(--bg-light);
  }
  .stale {
    color: var(--orange);
    font-size: 0.8rem;
    font-weight: 400;
  }
  .memory-group {
    border-top: 1px solid var(--bg-light);
  }
  .group-toggle {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    padding: 8px 14px;
    background: none;
    border: 0;
    color: var(--text);
    font: inherit;
    font-weight: 600;
    text-align: left;
    cursor: pointer;
  }
  .chev {
    display: inline-flex;
    color: var(--text-2);
    transition: transform 0.15s;
  }
  .chev.open {
    transform: rotate(90deg);
  }
  .table-wrap {
    overflow-x: auto;
    padding-bottom: 6px;
    border-top: 1px solid var(--bg-light);
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.9rem;
  }
  th,
  td {
    padding: 6px 14px;
    text-align: left;
    white-space: nowrap;
  }
  th {
    color: var(--text-2);
    font-weight: 600;
    font-size: 0.8rem;
  }
  tbody tr {
    border-top: 1px solid var(--bg-light);
  }
  .num {
    text-align: right;
    font-variant-numeric: tabular-nums;
  }
  .key {
    font-family: var(--font-mono, monospace);
  }
  .ago {
    color: var(--text-2);
  }
  .off {
    color: var(--text-2);
  }
  .badge {
    margin-left: 8px;
    padding: 1px 6px;
    border-radius: 1rem;
    background: color-mix(in oklab, var(--accent) 22%, transparent);
    color: var(--accent);
    font-family: inherit;
    font-size: 0.7rem;
    font-weight: 600;
    white-space: nowrap;
    vertical-align: 1px;
  }
  .sec :global(.row) {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 320px;
    align-items: center;
    gap: 24px;
    padding: 12px;
    border-top: 1px solid var(--bg-light);
  }
  .sec :global(.hint) {
    font-size: 0.85rem;
    color: var(--text-2);
  }
  .sec :global(.hint.bad) {
    color: var(--red);
  }
  .sec :global(.controls) {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
  }
  .sec :global(.field) {
    display: inline-flex;
    align-items: center;
    gap: 8px;
  }
  @media (max-width: 700px) {
    thead {
      display: none;
    }
    tbody tr {
      display: grid;
      grid-template-columns: 1fr auto auto;
      gap: 2px 14px;
      padding: 6px 14px;
    }
    td {
      padding: 0;
      white-space: normal;
    }
    td.key {
      grid-column: 1 / -1;
      overflow-wrap: anywhere;
    }
    td[data-label]::before {
      content: attr(data-label) ": ";
      color: var(--text-2);
    }
    .ago {
      grid-column: 1 / -1;
    }
    .sec :global(.row) {
      grid-template-columns: 1fr;
      gap: 8px;
    }
  }
</style>
