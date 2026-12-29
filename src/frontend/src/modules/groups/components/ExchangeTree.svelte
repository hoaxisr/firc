<script module lang="ts">
  export type TreeItem = {
    key: string;
    text: string;
    note?: string;
    tone?: "new" | "warn";
    off?: boolean;
  };

  export type TreeGroup = {
    key: string;
    name: string;
    note: string;
    hint?: string;
    tone?: "new";
    off?: boolean;
    items: TreeItem[];
  };
</script>

<script lang="ts">
  import type { Snippet } from "svelte";

  import Checkbox from "../../../components/ui/Checkbox.svelte";
  import { t } from "../../../data/locale.svelte";

  import { ChevronRight } from "../../../components/ui/icons";
  import type { Picks } from "../exchange";

  type Props = {
    groups: TreeGroup[];
    strategies: TreeItem[];
    picks: Picks;
    onpick: (keys: string[], on: boolean) => void;
    extra?: Snippet<[number]>;
    about?: string;
  };

  let { groups, strategies, picks, onpick, extra, about }: Props = $props();

  const BLOCK = 200;

  let opened = $state.raw<ReadonlyMap<string, number>>(new Map());

  const keysOf = (group: TreeGroup) =>
    group.off
      ? []
      : [group.key, ...group.items.filter((item) => !item.off).map((item) => item.key)];
  const every = $derived([
    ...groups.flatMap(keysOf),
    ...strategies.filter((item) => !item.off).map((item) => item.key),
  ]);
  const whole = $derived(every.length > 0 && every.every((key) => picks.has(key)));

  function turn(key: string) {
    const next = new Map(opened);
    if (!next.delete(key)) next.set(key, BLOCK);
    opened = next;
  }
</script>

{#snippet row(item: TreeItem, stacked: boolean)}
  <label class="row" class:off={item.off}>
    <Checkbox
      checked={!item.off && picks.has(item.key)}
      disabled={item.off}
      on:change={(e) => onpick([item.key], e.detail.checked)}
    />
    <span class="what" class:stacked>
      <span class="text">{item.text}</span>
      {#if item.note}<span class="note" data-tone={item.tone}>{item.note}</span>{/if}
    </span>
  </label>
{/snippet}

{#snippet all()}
  <button
    type="button"
    class="link"
    disabled={every.length === 0}
    onclick={() => onpick(every, !whole)}
  >
    {whole ? t("Untick all") : t("Tick all")}
  </button>
{/snippet}

{#if groups.length > 0}
  <section>
    <div class="head"><span>{t("Groups")}</span>{@render all()}</div>
    <div class="box" data-groups>
      {#each groups as group, g (group.key)}
        {@const keys = keysOf(group)}
        {@const full = keys.length > 0 && keys.every((key) => picks.has(key))}
        {@const shown = opened.get(group.key) ?? 0}
        {@const open = shown > 0}
        <div class="group">
          <div class="row lead" class:off={group.off}>
            <label class="pick">
              <Checkbox
                checked={full}
                mixed={!full && picks.has(group.key) && !group.off}
                disabled={group.off}
                on:change={() => onpick(keys, !full)}
              />
              <span class="what stacked">
                <span class="text">{group.name}</span>
                <span class="note" data-tone={group.tone}>{group.note}</span>
                {#if group.hint}<span class="note">{group.hint}</span>{/if}
              </span>
            </label>
            {@render extra?.(g)}
            <button
              type="button"
              class="turn"
              class:open
              aria-expanded={open}
              aria-label={t("What is in the group {name}").replace("{name}", () => group.name)}
              disabled={group.items.length === 0}
              onclick={() => turn(group.key)}
            >
              <ChevronRight size={18} />
            </button>
          </div>
          {#if open}
            <div class="items">
              {#each group.items.slice(0, shown) as item (item.key)}{@render row(
                  item,
                  false,
                )}{/each}
              {#if group.items.length > shown}
                <button
                  type="button"
                  class="link more"
                  onclick={() => (opened = new Map(opened).set(group.key, shown + BLOCK))}
                >
                  {t("Show {n} more").replace(
                    "{n}",
                    String(Math.min(BLOCK, group.items.length - shown)),
                  )}
                </button>
              {/if}
            </div>
          {/if}
        </div>
      {/each}
    </div>
  </section>
{/if}
{#if strategies.length > 0}
  <section>
    <div class="head">
      <span>{t("Bypass strategies")}</span>
      {#if groups.length === 0}{@render all()}{/if}
    </div>
    <div class="box" data-strategies>
      {#each strategies as item (item.key)}{@render row(item, true)}{/each}
    </div>
    {#if about}<p class="about">{about}</p>{/if}
  </section>
{/if}

<style>
  .head {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    margin-bottom: 0.4rem;
    color: var(--text-2);
    font-size: 0.9rem;
  }

  .link {
    padding: 0;
    border: 0;
    background: none;
    color: var(--accent);
    font: inherit;
    cursor: pointer;
  }

  .link:disabled {
    opacity: 0.5;
    cursor: default;
  }

  .box {
    border: 1px solid var(--bg-light-extra);
    border-radius: 0.5rem;
    overflow: hidden;
  }

  .box :global(.checkbox:not([data-checked]) .box) {
    border-color: color-mix(in srgb, var(--text-2) 45%, var(--bg-dark));
  }

  .group + .group,
  .box > .row + .row {
    border-top: 1px solid var(--bg-light-extra);
  }

  .row {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    box-sizing: border-box;
    min-height: 3.25rem;
    padding: 0.5rem 0.75rem;
    cursor: pointer;
  }

  .row.lead {
    cursor: default;
  }

  .row.off {
    color: var(--text-2);
    cursor: default;
  }

  .pick {
    display: flex;
    flex: 1;
    align-items: center;
    gap: 0.75rem;
    min-width: 0;
    cursor: pointer;
  }

  .row.off .pick {
    cursor: default;
  }

  .turn {
    display: grid;
    flex: none;
    place-items: center;
    width: 2rem;
    height: 2rem;
    margin-right: -0.4rem;
    padding: 0;
    border: 0;
    border-radius: 0.4rem;
    background: none;
    color: var(--text-2);
    cursor: pointer;
  }

  .turn:not(:disabled):hover {
    background: var(--bg-light);
    color: var(--text);
  }

  .turn:disabled {
    visibility: hidden;
  }

  .turn :global(svg) {
    transition: transform 0.12s ease;
  }

  .turn.open :global(svg) {
    transform: rotate(90deg);
  }

  .what {
    display: flex;
    flex: 1;
    align-items: baseline;
    justify-content: space-between;
    gap: 0.1rem 1rem;
    min-width: 0;
    line-height: 1.3;
  }

  .what.stacked {
    flex-direction: column;
    align-items: stretch;
  }

  .text {
    min-width: 0;
    overflow-wrap: anywhere;
  }

  .note {
    color: var(--text-2);
    font-size: 0.85rem;
  }

  .what:not(.stacked) .note {
    flex: none;
    max-width: 60%;
    text-align: right;
  }

  .note[data-tone="new"] {
    color: var(--accent);
  }

  .note[data-tone="warn"] {
    color: var(--yellow-bright);
  }

  .items {
    padding: 0.35rem 0;
    border-top: 1px solid var(--bg-light-extra);
    background: var(--bg-dark-extra);
  }

  .items .row {
    min-height: 2.1rem;
    padding-block: 0.25rem;
    padding-left: calc(0.75rem + 20px + 0.75rem);
    font-size: 0.95rem;
  }

  .more {
    padding: 0.5rem 0.75rem 0.4rem calc(0.75rem + 20px + 0.75rem);
    font-size: 0.9rem;
  }

  .about {
    margin: 0.4rem 0 0;
    color: var(--text-2);
    font-size: 0.85rem;
  }

  @media (max-width: 600px) {
    .row.lead {
      flex-wrap: wrap;
      row-gap: 0.5rem;
    }

    .items .row {
      min-height: 2.75rem;
    }

    .items .what {
      flex-direction: column;
      align-items: stretch;
    }

    .what:not(.stacked) .note {
      max-width: none;
      text-align: left;
    }
  }
</style>
