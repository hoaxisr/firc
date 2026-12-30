<script lang="ts">
  import Button from "../../../components/ui/Button.svelte";
  import Select from "../../../components/ui/Select.svelte";
  import Tooltip from "../../../components/ui/Tooltip.svelte";
  import { interfaces } from "../../../data/interfaces.svelte";
  import { locale, t } from "../../../data/locale.svelte";
  import { ask } from "../../../utils/confirm.svelte";
  import { search } from "../strategy-search.svelte";
  import { STATE_POLL_MS, type TunnelsStore } from "../tunnels.svelte";
  import AdvancedSection from "./AdvancedSection.svelte";
  import DesyncMemoryDialog from "./DesyncMemoryDialog.svelte";
  import DesyncTable from "./DesyncTable.svelte";
  import OpkgHealthRow from "./OpkgHealthRow.svelte";
  import RouterPoliciesRow from "./RouterPoliciesRow.svelte";
  import UplinkSelect from "./UplinkSelect.svelte";

  import { ChevronRight, Clear } from "../../../components/ui/icons";
  import type { DesyncKey, Tunnel } from "../../../types";
  import { groupedRows, offerFor, unopened, unopenedText, type MemorySort } from "../desync";
  import { fallbackOptions } from "../tunnel-editor";
  import { plain, type ClientTunnel } from "../tunnels-data";

  let { store, tunnel = $bindable() }: { store: TunnelsStore; tunnel: ClientTunnel } = $props();

  const saved = $derived(store.isSaved(tunnel.id));
  const enabled = $derived(store.savedOf(tunnel.id)?.enable ?? false);
  const rows = $derived(store.desyncRows[tunnel.id] ?? []);
  const cut = $derived(store.desyncFull[tunnel.id] ?? false);
  const groups = $derived(store.desyncGroups[tunnel.id] ?? []);
  const sections = $derived(groupedRows(groups, rows));
  let expanded = $state<Record<string, boolean>>({});
  let sorts = $state<Partial<Record<string, MemorySort>>>({});
  let whole = $state(false);
  const total = $derived(store.stateOf(tunnel.id)?.desyncKeys ?? 0);
  const tunnels = $derived(plain(store.data as Tunnel[]));
  const fallbackState = $derived(store.stateOf(tunnel.id)?.fallback);
  const fallbackChoices = $derived(fallbackOptions(tunnel, tunnels, interfaces.list, t));
  const fallbackName = $derived(
    fallbackChoices.find((o) => o.value === fallbackState?.target)?.label ??
      fallbackState?.target ??
      "",
  );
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
      store.stopDesync(id);
    };
  });

  function pickFallback(value: string) {
    if (value === (tunnel.desyncFallback ?? "")) return;
    if (value === "") delete tunnel.desyncFallback;
    else tunnel.desyncFallback = value;
  }

  function find(offer: ReturnType<typeof offerFor>) {
    whole = false;
    search.open(offer);
  }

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

{#snippet memoryTable(entries: DesyncKey[], id: string, lost: DesyncKey[])}
  {#if entries.length === 0}
    <div class="empty">{t("Nothing learned yet")}</div>
  {:else}
    {#if lost.length > 0}
      <div class="lost" data-desync-lost>
        <span>{unopenedText(lost, cut, t, locale.current)}</span>
        <Button
          small
          class="find-btn"
          aria-haspopup="dialog"
          inactive={!enabled}
          aria-disabled={!enabled}
          onclick={() => search.open(offerFor(entries, tunnel.id))}
          data-desync-find>{t(search.running ? "Search is running" : "Find")}</Button
        >
      </div>
    {/if}
    <div class="table-wrap">
      <DesyncTable rows={entries} {now} bind:sort={sorts[id]} />
    </div>
  {/if}
{/snippet}

<section class="sec" data-desync-memory>
  <div class="sec-h">
    <span>{t("Strategy memory")}</span>
    <span class="count" data-desync-count
      >{total > rows.length
        ? t("{n} of {total}").replace("{n}", String(rows.length)).replace("{total}", String(total))
        : rows.length}</span
    >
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
      {@const lost = unopened(group.rows)}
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
          {#if lost.length > 0}
            <span class="lost-count" data-desync-lost-count
              >{t("no strategy {n}").replace("{n}", `${lost.length}${cut ? "+" : ""}`)}</span
            >
          {/if}
        </button>
        {#if expanded[group.id]}
          {@render memoryTable(group.rows, group.id, lost)}
        {/if}
      </div>
    {/each}
  {:else if rows.length === 0}
    <div class="empty" data-desync-empty>{t("Nothing learned yet")}</div>
  {:else}
    {@render memoryTable(rows, "", unopened(rows))}
  {/if}
  {#if rows.length > 0}
    <div class="more">
      <Button
        small
        class="find-btn"
        aria-haspopup="dialog"
        onclick={() => (whole = true)}
        data-desync-all>{t("Show all names")}</Button
      >
    </div>
  {/if}
</section>

{#if whole}
  <DesyncMemoryDialog
    {store}
    tunnel={{ id: tunnel.id, device: tunnel.device }}
    canFind={enabled}
    onclose={() => (whole = false)}
    onfind={find}
  />
{/if}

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
      <div class="name">{t("Fallback")}</div>
      <div class="hint">{t("Where flows go when no strategy opens them")}</div>
      {#if fallbackState}
        <div
          class="hint"
          class:bad={!fallbackState.up}
          id="desync-fallback-state-{tunnel.id}"
          data-desync-fallback-state
        >
          {t(fallbackState.up ? "Fallback: {target} — up" : "Fallback: {target} — down").replace(
            "{target}",
            () => fallbackName,
          )}
        </div>
      {/if}
    </div>
    <div class="controls">
      <span class="field">
        <Select
          ariaLabel={t("Fallback")}
          describedby={fallbackState ? `desync-fallback-state-${tunnel.id}` : undefined}
          options={fallbackChoices}
          bind:selected={() => tunnel.desyncFallback ?? "", pickFallback}
        />
      </span>
    </div>
  </div>
  <RouterPoliciesRow {store} bind:tunnel />
  <OpkgHealthRow bind:tunnel />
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
    overflow-wrap: anywhere;
    cursor: pointer;
  }
  .group-toggle .count {
    flex: none;
  }
  .lost-count {
    flex: none;
    color: var(--text-2);
    font-size: 0.85rem;
    font-weight: 400;
  }
  .lost {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 8px 14px;
    border-top: 1px solid var(--bg-light);
    font-size: 0.9rem;
    line-height: 1.35;
    text-wrap: balance;
  }
  .sec :global(.find-btn),
  .sec :global(.find-btn:hover) {
    flex: none;
    padding: 0.3rem 0.7rem;
    border-color: var(--bg-light-extra);
    background: var(--bg-light-extra);
    color: var(--text);
    font-size: 0.85rem;
  }
  .sec :global(.find-btn:not(.inactive):hover) {
    background: color-mix(in oklab, var(--text) 10%, var(--bg-light-extra));
  }
  .chev {
    display: inline-flex;
    flex: none;
    color: var(--text-2);
    transition: transform 0.15s;
  }
  .chev.open {
    transform: rotate(90deg);
  }
  .table-wrap {
    padding-bottom: 6px;
    border-top: 1px solid var(--bg-light);
  }
  .more {
    display: flex;
    justify-content: flex-end;
    padding: 10px 14px;
    border-top: 1px solid var(--bg-light);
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
    .sec :global(.row) {
      grid-template-columns: 1fr;
      gap: 8px;
    }
  }
</style>
