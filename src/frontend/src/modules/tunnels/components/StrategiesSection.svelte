<script lang="ts">
  import { untrack } from "svelte";

  import Button from "../../../components/ui/Button.svelte";
  import Tooltip from "../../../components/ui/Tooltip.svelte";
  import { t } from "../../../data/locale.svelte";
  import { ask } from "../../../utils/confirm.svelte";
  import { addStrategy, loadStrategies, removeStrategy, strategies } from "../strategies.svelte";

  import { Delete } from "../../../components/ui/icons";
  import type { StrategyRow } from "../../../types";
  import { HttpError } from "../../../utils/fetcher";
  import { strategyLabel } from "../desync";
  import { strategyGroups, strategyReason } from "../strategies";

  let { active }: { active: boolean } = $props();

  let name = $state("");
  let text = $state("");
  let addError = $state("");
  let busy = $state(false);
  let deleteError = $state<{ key: string; text: string } | null>(null);
  let removing = $state(false);

  $effect(() => {
    if (active) untrack(() => void loadStrategies(true));
  });

  const groups = $derived(strategyGroups(strategies.rows));
  const builtin = $derived([
    { kind: "golden", title: t("Golden"), rows: groups.golden },
    { kind: "silver", title: t("Silver"), rows: groups.silver },
    { kind: "quic", title: t("QUIC"), rows: groups.quic },
  ]);

  const keyOf = (row: StrategyRow) => row.id || `file:${row.name}`;

  function reason(error: unknown): string {
    return error instanceof HttpError ? strategyReason(error.message, t) : t("Request failed");
  }

  async function add() {
    if (busy) return;
    busy = true;
    addError = "";
    try {
      await addStrategy(name, text);
      name = "";
      text = "";
      if (strategies.failed) addError = t("Could not load strategies");
    } catch (error) {
      addError = reason(error);
    } finally {
      busy = false;
    }
  }

  async function remove(row: StrategyRow) {
    if (removing) return;
    deleteError = null;
    const ok = await ask({
      tone: "danger",
      title: t("Delete strategy {name}?").replace("{name}", () => row.name),
      message: t("The file is removed from the router and running desync tunnels restart."),
      confirm: t("Delete"),
    });
    if (!ok) return;
    removing = true;
    try {
      await removeStrategy(row.name);
      if (strategies.failed)
        deleteError = { key: keyOf(row), text: t("Could not load strategies") };
    } catch (error) {
      if (error instanceof HttpError && error.status === 404) await loadStrategies(true);
      else deleteError = { key: keyOf(row), text: reason(error) };
    } finally {
      removing = false;
    }
  }
</script>

<section class="sec" data-strategies>
  <div class="sec-h">{t("Desync strategies")}</div>
  <div class="hint">
    {t(
      "Built-in strategies are fixed. Paste nfqws2 options to add your own; daemon options in the text are ignored.",
    )}
  </div>

  {#if strategies.failed && !strategies.loaded}
    <div class="refusal" role="alert">
      {t("Could not load strategies")}
      <Button small class="text-btn" onclick={() => void loadStrategies(true)}>
        {t("Try again")}
      </Button>
    </div>
  {:else if strategies.loaded}
    {#each builtin as group (group.kind)}
      <details class="group" data-strategies-group={group.kind}>
        <summary>
          {group.title}
          <span class="count">{group.rows.length}</span>
        </summary>
        {#each group.rows as row (row.id)}
          <div class="row fixed" data-strategy-row={row.id}>
            <span class="label">{strategyLabel(row.id, t)}</span>
            {#if row.text}<code title={row.text}>{row.text}</code>{/if}
          </div>
        {/each}
      </details>
    {/each}

    <div class="group own" data-strategies-group="own">
      <div class="own-h">
        {t("Own")}
        <span class="count">{groups.own.length}</span>
      </div>
      {#each groups.own as row (keyOf(row))}
        <div class="row" data-strategy-row={keyOf(row)}>
          <span class="label">{row.name}</span>
          <span class="del">
            <Tooltip value={t("Delete")}>
              <Button
                small
                aria-label={t("Delete")}
                inactive={removing}
                onclick={() => void remove(row)}
              >
                <Delete size={20} />
              </Button>
            </Tooltip>
          </span>
          {#if row.text}<code title={row.text}>{row.text}</code>{/if}
          {#if row.note}<span class="note" data-strategy-note>{row.note}</span>{/if}
          {#if row.error}<span class="err" data-strategy-error>{row.error}</span>{/if}
          {#if deleteError?.key === keyOf(row)}
            <span class="err" role="alert" data-strategy-delete-error>{deleteError.text}</span>
          {/if}
        </div>
      {:else}
        <div class="empty">{t("No own strategies yet")}</div>
      {/each}
    </div>
  {/if}

  <form
    class="add"
    onsubmit={(event) => {
      event.preventDefault();
      void add();
    }}
  >
    <input
      type="text"
      autocomplete="off"
      autocapitalize="off"
      spellcheck="false"
      aria-label={t("Strategy name")}
      placeholder={t("Strategy name")}
      bind:value={name}
    />
    <textarea
      rows="4"
      spellcheck="false"
      aria-label={t("Strategy text")}
      placeholder="--lua-desync=multisplit:pos=1,midsld"
      bind:value={text}
    ></textarea>
    <div class="add-hint" data-strategy-add-hint>
      {t("Adding a strategy restarts running desync tunnels.")}
    </div>
    {#if addError}
      <div class="err" role="alert" data-strategy-add-error>{addError}</div>
    {/if}
    <div class="actions">
      <Button small class="text-btn" type="submit" inactive={busy}>{t("Add")}</Button>
    </div>
  </form>
</section>

<style>
  .sec {
    margin-top: 1rem;
    border-radius: 10px;
    background: var(--bg-light);
    overflow: hidden;
  }
  .sec-h {
    padding: 8px 14px;
    font-weight: 600;
    font-size: 1.05rem;
  }
  .hint {
    padding: 0 14px 8px;
    color: var(--text-2);
    font-size: 0.85rem;
  }
  .refusal {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 4px 14px 8px;
    color: var(--red);
    font-size: 0.9rem;
  }
  .group {
    border-top: 1px solid var(--bg-light-extra);
  }
  summary,
  .own-h {
    cursor: pointer;
    padding: 8px 14px;
    font-weight: 600;
  }
  .own-h {
    cursor: default;
  }
  .count {
    margin-left: 6px;
    color: var(--text-2);
    font-weight: 400;
    font-size: 0.85rem;
  }
  .row {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    align-items: center;
    column-gap: 0.75rem;
    padding: 4px 14px;
  }
  .row.fixed {
    grid-template-columns: 8rem minmax(0, 1fr);
  }
  .row.fixed code {
    grid-column: 2;
  }
  .label {
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .del {
    grid-column: 2;
    grid-row: 1;
  }
  code {
    grid-column: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    color: var(--text-2);
    font-size: 0.8rem;
  }
  .note {
    grid-column: 1 / -1;
    color: var(--yellow);
    font-size: 0.8rem;
  }
  .err {
    grid-column: 1 / -1;
    color: var(--red);
    font-size: 0.85rem;
    overflow-wrap: anywhere;
  }
  .empty {
    padding: 4px 14px 8px;
    color: var(--text-2);
    font-size: 0.85rem;
  }
  .add {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px 14px 12px;
    border-top: 1px solid var(--bg-light-extra);
  }
  .add input,
  .add textarea {
    box-sizing: border-box;
    width: 100%;
    padding: 6px 10px;
    border-radius: 8px;
    background: var(--bg-light-extra);
    border: 1px solid var(--bg-light-extra);
    color: var(--text);
    font: inherit;
  }
  .add textarea {
    font-family: monospace;
    font-size: 0.85rem;
    resize: vertical;
  }
  .add-hint {
    color: var(--text-2);
    font-size: 0.85rem;
  }
  .actions {
    display: flex;
    justify-content: flex-end;
  }
  .actions :global(.text-btn),
  .refusal :global(.text-btn) {
    font-size: 0.85rem;
    border: 1px solid var(--bg-light-extra);
    background: var(--bg-light-extra);
    color: var(--text);
    padding: 0.25rem 0.9rem;
  }
</style>
