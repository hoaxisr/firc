<script lang="ts">
  import { onMount, tick } from "svelte";

  import Button from "../../../components/ui/Button.svelte";
  import GenericDialog from "../../../components/ui/GenericDialog.svelte";
  import Select from "../../../components/ui/Select.svelte";
  import { t } from "../../../data/locale.svelte";
  import { verdictOf } from "../strategies.svelte";
  import type { TunnelsStore } from "../tunnels.svelte";
  import DesyncTable from "./DesyncTable.svelte";

  import type { DesyncGroup, DesyncKey } from "../../../types";
  import {
    groupedRows,
    memoryFilters,
    offerFor,
    searchedRows,
    unopened,
    type MemorySort,
  } from "../desync";
  import { desyncRefusal } from "../tunnels-data";

  const LIMIT = 1024;
  const EVERY = "all";

  type Props = {
    store: TunnelsStore;
    tunnel: { id: string; device: string };
    canFind: boolean;
    onclose: () => void;
    onfind: (offer: ReturnType<typeof offerFor>) => void;
  };

  let { store, tunnel, canFind, onclose, onfind }: Props = $props();

  let rows = $state.raw<DesyncKey[]>([]);
  let groups = $state.raw<DesyncGroup[]>([]);
  let now = $state(0);
  let loaded = $state(false);
  let loading = $state(false);
  let failure = $state("");
  let busy = $state(false);
  let query = $state("");
  let filter = $state<keyof typeof memoryFilters>("all");
  let group = $state(EVERY);
  let sort = $state<MemorySort | undefined>({ key: "at", direction: "desc" });
  let field = $state<HTMLInputElement>();
  let list = $state<HTMLElement>();

  const sections = $derived(groups.length > 1 ? groupedRows(groups, rows) : []);
  const inGroup = $derived(sections.find(({ id }) => id === group)?.rows ?? rows);
  const shown = $derived(searchedRows(inGroup.filter(memoryFilters[filter]), query, verdictOf));
  const lost = $derived.by(() => {
    const names = new Set(unopened(rows).map(({ key }) => key));
    return new Set(
      rows
        .filter((row) => names.has(row.key) && memoryFilters.lost(row))
        .map((row) => row.proto + row.key),
    );
  });
  const chips = $derived(
    (
      [
        ["all", t("All names")],
        ["lost", t("Without a strategy")],
        ["tcp", t("Sites (TCP)")],
        ["quic", "QUIC"],
      ] as const
    ).map(([value, label]) => ({
      value,
      label,
      count: inGroup.filter(memoryFilters[value]).length,
    })),
  );
  const choices = $derived([
    { value: EVERY, label: t("All groups") },
    ...sections.map(({ id, name }) => ({
      value: id,
      label: id ? name.trim() || t("untitled") : t("Other domains"),
    })),
  ]);
  const total = $derived(
    shown.length === rows.length
      ? t("Total: {n}, the limit is {max}")
          .replace("{n}", String(rows.length))
          .replace("{max}", String(LIMIT))
      : t("Shown: {n} of {total}")
          .replace("{n}", String(shown.length))
          .replace("{total}", String(rows.length)),
  );

  async function load() {
    if (loading || busy) return;
    loading = true;
    failure = "";
    try {
      const answer = await store.wholeMemory(tunnel.id);
      rows = answer.keys ?? [];
      groups = answer.groups ?? [];
      if (!choices.some(({ value }) => value === group)) group = EVERY;
      now = Date.now() / 1000;
      loaded = true;
    } catch (error) {
      failure = desyncRefusal(error, t);
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    void load();
    void tick().then(() => field?.focus({ preventScroll: true }));
  });

  const buttons = () => list?.querySelectorAll<HTMLElement>("[data-desync-forget]") ?? [];

  async function forget(row: DesyncKey) {
    if (busy || loading) return;
    busy = true;
    failure = "";
    try {
      await store.forgetDesync(tunnel.id, row);
    } catch (error) {
      failure = desyncRefusal(error, t);
      return;
    } finally {
      busy = false;
    }
    const held = document.activeElement?.closest("[data-desync-row]");
    const at = [...buttons()].findIndex((button) => held?.contains(button));
    rows = rows.filter(({ key, proto }) => key !== row.key || proto !== row.proto);
    await tick();
    if (at < 0 || held?.isConnected) return;
    const left = buttons();
    (left[Math.min(at, left.length - 1)] ?? field)?.focus({ preventScroll: true });
  }

  const find = (row: DesyncKey) =>
    onfind(
      offerFor(
        rows.filter(({ key }) => key === row.key),
        tunnel.id,
      ),
    );
</script>

<GenericDialog
  open={true}
  title={t("Strategy memory: {device}").replace("{device}", () => tunnel.device)}
  maxWidth={860}
  contentClass="memory-dialog"
  on:close={onclose}
>
  <div slot="body" class="whole" data-desync-whole>
    <div class="tools">
      <input
        type="search"
        autocomplete="off"
        autocapitalize="off"
        spellcheck="false"
        placeholder={t("Site name or strategy")}
        aria-label={t("Site name or strategy")}
        bind:this={field}
        bind:value={query}
        data-desync-search
      />
      {#if sections.length > 0}
        <span class="groups">
          <Select ariaLabel={t("Group")} options={choices} bind:selected={group} />
        </span>
      {/if}
    </div>
    <div class="chips">
      {#each chips as chip (chip.value)}
        <button
          type="button"
          class="chip"
          aria-pressed={filter === chip.value}
          onclick={() => (filter = chip.value)}
          data-desync-filter={chip.value}>{chip.label} {chip.count}</button
        >
      {/each}
    </div>
    {#if failure}
      <div class="failure" role="alert" data-desync-failure>{failure}</div>
    {/if}
    <div class="list" bind:this={list}>
      {#if shown.length > 0}
        <DesyncTable
          rows={shown}
          {now}
          bind:sort
          whole={{ lost, canFind, busy: busy || loading }}
          onfind={find}
          onforget={(row) => void forget(row)}
        />
      {:else if loading && !loaded}
        <div class="none">{t("Loading...")}</div>
      {:else if loaded}
        <div class="none" data-desync-none>
          {t(rows.length > 0 ? "Nothing matched" : "Nothing learned yet")}
        </div>
      {/if}
    </div>
  </div>
  <div slot="actions" class="foot">
    <span role="status" data-desync-total>{loaded ? total : ""}</span>
    <Button
      small
      type="button"
      class="again"
      inactive={loading || busy}
      aria-disabled={loading || busy}
      onclick={() => void load()}
      data-desync-reload>{t("Refresh")}</Button
    >
  </div>
</GenericDialog>

<style>
  .whole {
    display: flex;
    flex-direction: column;
    height: 100%;
  }
  .tools {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }
  .tools input {
    flex: 1 1 14rem;
    box-sizing: border-box;
    min-width: 0;
    padding: 7px 12px;
    border: 1px solid var(--bg-light-extra);
    border-radius: 8px;
    background: var(--bg-light);
    color: var(--text);
    font: inherit;
    font-size: 0.95rem;
  }
  .tools input::placeholder {
    color: var(--text-2);
  }
  .tools input:focus {
    outline: none;
    border-color: var(--accent);
  }
  .groups {
    flex: 0 1 14rem;
    min-width: 0;
  }
  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin: 10px 0;
  }
  .chip {
    padding: 3px 11px;
    border: 1px solid var(--bg-light-extra);
    border-radius: 1rem;
    background: none;
    color: var(--text-2);
    font: inherit;
    font-size: 0.85rem;
    font-variant-numeric: tabular-nums;
    cursor: pointer;
  }
  .chip:hover {
    color: var(--text);
  }
  .chip[aria-pressed="true"] {
    border-color: color-mix(in oklab, var(--accent) 55%, transparent);
    background: color-mix(in oklab, var(--accent) 22%, transparent);
    color: var(--text);
  }
  .chip:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 1px;
  }
  .failure {
    margin-bottom: 8px;
    color: var(--red);
    font-size: 0.9rem;
  }
  .list {
    flex: 1 1 auto;
    min-height: 0;
    margin: 0 -1rem;
    border-block: 1px solid var(--bg-light);
    overflow-y: auto;
    scrollbar-width: thin;
    scrollbar-color: color-mix(in srgb, var(--text-2) 40%, var(--bg-dark)) transparent;
  }
  .none {
    padding: 24px 14px;
    color: var(--text-2);
    text-align: center;
  }
  .foot {
    display: flex;
    flex: 1;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 8px 12px;
    color: var(--text-2);
    font-size: 0.9rem;
  }
  .foot :global(.again) {
    padding: 0.4rem 0.9rem;
    border-color: var(--bg-light-extra);
    background: var(--bg-light-extra);
    color: var(--text);
    font-size: 0.9rem;
  }
  :global([data-dialog-content].memory-dialog) {
    height: min(46rem, calc(100dvh - 2rem));
  }
  :global(.memory-dialog .body) {
    padding-right: 0;
    overflow: visible;
    scrollbar-gutter: auto;
  }
  @media (max-width: 700px) {
    :global([data-dialog-content].memory-dialog) {
      max-width: 100vw;
      height: 100dvh;
      max-height: 100dvh;
      border: 0;
      border-radius: 0;
    }
    .groups {
      flex: 1 1 14rem;
    }
    .tools input {
      font-size: 1rem;
    }
  }
  @media (max-width: 600px) {
    .list {
      margin: 0 -0.75rem;
    }
  }
</style>
