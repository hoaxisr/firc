<script lang="ts">
  import { tick, untrack } from "svelte";

  import Button from "../../../components/ui/Button.svelte";
  import { locale, t } from "../../../data/locale.svelte";
  import { strategyPrefs } from "../../../data/strategy-prefs.svelte";
  import { ask } from "../../../utils/confirm.svelte";
  import {
    fileFailure,
    loadStrategies,
    ordering,
    removeStrategy,
    removeStrategyFile,
    saveOrder,
    shownOrder,
    strategies,
    strategyFailure,
    strategyFiles,
    uploadStrategyFile,
  } from "../strategies.svelte";
  import { search, type SearchTunnel } from "../strategy-search.svelte";
  import AddStrategiesDialog from "./AddStrategiesDialog.svelte";
  import FindStrategiesDialog from "./FindStrategiesDialog.svelte";
  import OrderGrip from "./OrderGrip.svelte";
  import OwnStrategy from "./StrategyRow.svelte";

  import { ChevronRight } from "../../../components/ui/icons";
  import { changes } from "../../../data/changes";
  import { draggable, droppable, type Edge } from "../../../lib/dnd";
  import type { StrategyFile, StrategyRow } from "../../../types";
  import { HttpError } from "../../../utils/fetcher";
  import { strategyLabel } from "../desync";
  import {
    BUILT_IN,
    describe,
    orderOf,
    placed,
    placeText,
    shortDate,
    statusOf,
    stepped,
    strategyGroups,
    withKeys,
  } from "../strategies";
  import { searchEnded, searchLine } from "../strategy-check-text";
  import { orderAfterDrop } from "../tunnel-editor";

  const SAID_MS = 5000;
  const SEARCH_GAP_MS = 3000;

  let { active, tunnels }: { active: boolean; tunnels: SearchTunnel[] } = $props();

  let section = $state<HTMLElement>();
  let dialog = $state.raw<{ saved: StrategyRow[] } | null>(null);
  let busy = $state(false);
  const none = { key: "", text: "", cause: "" };
  let failure = $state(none);
  let said = $state("");
  let refused = $state("");
  let unfolded = $state({ sites: false, quic: false });
  let showFiles = $state(false);
  const open = $derived(strategyPrefs.current.open);

  $effect(() => {
    if (!active) {
      dialog = null;
      return;
    }
    untrack(() => {
      failure = none;
      said = "";
      ordering.failed = "";
      void loadStrategies(true, true);
    });
    return () => search.close();
  });

  $effect(() => {
    if (search.finding) refused = "";
  });

  $effect(() => {
    const front = !active || dialog ? "off" : search.finding ? "dialog" : "block";
    untrack(() => search.watch(front));
    return () => search.watch("off");
  });

  $effect(() =>
    untrack(() =>
      changes.watch({ part: "strategies", read: () => search.look(), gapMs: SEARCH_GAP_MS }),
    ),
  );

  const hunt = $derived.by(() => {
    if (search.running) return searchLine(search.check!, search.check!.found ?? 0, t);
    return search.news ? searchEnded(search.check!, search.check!.found ?? 0, t) : "";
  });

  const findButton = () => section?.querySelector<HTMLElement>("[data-strategies-find]");

  function openFind(tunnel = "") {
    search.open();
    if (!search.running) search.tunnel = tunnel;
  }

  async function closeFind() {
    search.close();
    await tick();
    setTimeout(() => {
      if (document.activeElement === document.body) findButton()?.focus({ preventScroll: true });
    });
  }

  async function stopSearch() {
    await search.stop();
    await tick();
    if (document.activeElement !== document.body) return;
    section?.querySelector<HTMLElement>("[data-search-open]")?.focus({ preventScroll: true });
  }

  $effect(() => {
    if (!said) return;
    const timer = setTimeout(() => (said = ""), SAID_MS);
    return () => clearTimeout(timer);
  });

  $effect(() => {
    strategyFiles.watched = active && open && showFiles;
    return () => {
      strategyFiles.watched = false;
    };
  });

  const groups = $derived(strategyGroups(strategies.rows));

  const own = $derived(withKeys(groups.own, (row) => row.id || `file:${row.name}`));
  const files = $derived(withKeys(strategyFiles.list, (file) => `blob:${file.name}`));
  const ordered = $derived(groups.own.length > 0 && shownOrder() !== undefined);
  const places = $derived(
    placed([...new Set(groups.own.filter((row) => row.id).map((row) => row.name))], shownOrder()),
  );
  const line = $derived([
    ...own.filter(({ item }) => !item.id),
    ...places.flatMap((name): { key: string; item: StrategyRow | null }[] =>
      name === BUILT_IN
        ? [{ key: BUILT_IN, item: null }]
        : own.filter(({ item }) => item.id && item.name === name),
    ),
  ]);
  const below = $derived(places.at(-1) !== BUILT_IN);

  function reorder(next: string[], moved: string) {
    if (next.join("\n") === places.join("\n")) return false;
    void saveOrder(orderOf(next));
    said = placeText(next, moved, t);
    return true;
  }

  const drop = (moved: string, target: string, edge: Edge) =>
    reorder(orderAfterDrop(places, moved, target, edge), moved);

  async function step(item: string, by: -1 | 1) {
    if (!reorder(stepped(places, item, by), item)) return;
    await tick();
    section
      ?.querySelector<HTMLElement>(`[data-order-grip="${CSS.escape(item)}"]`)
      ?.focus({ preventScroll: true });
  }

  async function automatic() {
    const was = held();
    void saveOrder(undefined);
    await refocus(was, () => section?.querySelector<HTMLElement>("[data-order-grip]"));
  }

  function causeOf(key: string): string {
    const row = own.find((r) => r.key === key)?.item;
    if (row) return JSON.stringify([row.code, row.arg, row.groups]);
    const file = files.find((f) => f.key === key)?.item;
    return file ? JSON.stringify(file.usedBy) : "gone";
  }

  $effect(() => {
    if (failure.key && failure.cause !== causeOf(failure.key)) failure = none;
  });

  async function run(
    key: string,
    act: () => Promise<void>,
    reason: (error: unknown) => string,
  ): Promise<boolean> {
    if (busy) return false;
    busy = true;
    failure = none;
    said = "";
    try {
      await act();
      return true;
    } catch (error) {
      failure = { key, text: reason(error), cause: causeOf(key) };
      return false;
    } finally {
      busy = false;
    }
  }

  const unfound = (error: unknown) => error instanceof HttpError && error.status === 404;

  const unlessGone = (stays: () => boolean) => (error: unknown) => {
    if (!unfound(error) || stays()) throw error;
  };

  const orByHand =
    (reason: (error: unknown) => string, folder: string) =>
    (error: unknown): string =>
      unfound(error)
        ? t(
            "The router did not find a file by this name. Remove it on the router by hand, from the folder {folder}",
          ).replace("{folder}", () => folder)
        : reason(error);

  const held = () =>
    section?.contains(document.activeElement) ? (document.activeElement as HTMLElement) : null;

  type Focus = { was: HTMLElement; find: () => HTMLElement | null | undefined };
  let owed: Focus | null = null;

  async function refocus(was: HTMLElement | null, find: Focus["find"]) {
    owed = was && { was, find };
    await tick();
    passFocus();
  }

  function passFocus() {
    if (!owed || owed.was.isConnected) return;
    const { find } = owed;
    owed = null;
    if (document.activeElement === document.body) find()?.focus({ preventScroll: true });
  }

  $effect(() => {
    void [strategies.rows, strategies.failed, strategyFiles.list, strategyFiles.failed];
    passFocus();
  });

  async function retry() {
    const was = held();
    await loadStrategies(true, true);
    await refocus(was, () => section?.querySelector<HTMLElement>(".toggle") ?? addButton());
  }

  const addButton = () => section?.querySelector<HTMLElement>("[data-strategies-add]");

  function deleteButton(list: string, index: number) {
    const buttons = section?.querySelectorAll<HTMLElement>(`${list} [data-strategy-delete]`);
    if (!buttons?.length) return addButton();
    return buttons[Math.min(index, buttons.length - 1)];
  }

  async function added(names: string[], focus: boolean) {
    said = t("Added: {names}").replace("{names}", () => names.join(", "));
    strategyPrefs.current.open = true;
    if (!focus) return;
    dialog = null;
    search.close();
    await tick();
    const first = `[data-strategy-row="${CSS.escape(`user:${names[0]}`)}"] .toggle`;
    (section?.querySelector<HTMLElement>(first) ?? addButton())?.focus();
  }

  function notAdded(error: unknown) {
    refused = t("Strategies were not added. {reason}").replace("{reason}", () =>
      strategyFailure(error),
    );
  }

  async function remove(key: string, row: StrategyRow) {
    const was = held();
    const index = own.findIndex((r) => r.key === key);
    const ok = await ask({
      tone: "danger",
      title: t("Delete strategy {name}?").replace("{name}", () => row.name),
      message: t("The file is removed from the router and running desync tunnels restart."),
      confirm: t("Delete"),
    });
    if (!ok) return;
    const done = await run(
      key,
      () =>
        removeStrategy(row.name).catch(
          unlessGone(() => !strategies.failed && own.some((r) => r.key === key)),
        ),
      orByHand(strategyFailure, "/opt/etc/firc/strategies"),
    );
    if (done) said = t("Deleted: {name}").replace("{name}", () => row.name);
    await refocus(was, () => deleteButton("[data-strategies-own]", index));
  }

  async function removeFile(key: string, file: StrategyFile) {
    const was = held();
    const index = files.findIndex((f) => f.key === key);
    const ok = await ask({
      tone: "danger",
      title: t("Delete the file {name}?").replace("{name}", () => file.name),
      message: t("The file is removed from the router."),
      confirm: t("Delete"),
    });
    if (!ok) return;
    const done = await run(
      key,
      () =>
        removeStrategyFile(file.name).catch(
          unlessGone(() => !strategyFiles.failed && files.some((f) => f.key === key)),
        ),
      orByHand(fileFailure, "/opt/etc/firc/blobs"),
    );
    if (done) said = t("Deleted: {name}").replace("{name}", () => file.name);
    await refocus(was, () => deleteButton("[data-strategies-files]", index));
  }

  async function upload(key: string, row: StrategyRow, wanted: string, file: File) {
    const was = held();
    if (!(await run(key, () => uploadStrategyFile(wanted, file), fileFailure))) return;
    const now = own.find((r) => r.key === key)?.item;
    if (now && !strategies.failed) {
      const { text } = statusOf(now, strategies.running, t, locale.current);
      said = `${row.name}: ${text}`;
    }
    await refocus(was, () =>
      section?.querySelector<HTMLElement>(`[data-strategy-row="${CSS.escape(key)}"] .toggle`),
    );
  }

  const uploaded = (file: StrategyFile) =>
    t("{n} B, uploaded {date}")
      .replace("{n}", String(file.size))
      .replace("{date}", () => shortDate(file.at, locale.current));
</script>

{#snippet fold(label: string, open: boolean, controls: string, toggle: () => void)}
  <button
    type="button"
    class="fold"
    aria-expanded={open}
    aria-controls={open ? controls : undefined}
    onclick={toggle}
  >
    <span class="chev" class:open><ChevronRight size={16} /></span>
    {label}
  </button>
{/snippet}

{#snippet told(row: StrategyRow)}
  <span class="label">{strategyLabel(row.id, t)}</span>
  <span class="about">{describe(row.parts, t, locale.current)}</span>
{/snippet}

{#snippet builtin(which: "sites" | "quic", label: string, check: string)}
  {@const rows = groups[which]}
  <div class="fold-line">
    {@render fold(
      label.replace("{n}", String(rows.length)),
      unfolded[which],
      `strategies-${which}`,
      () => (unfolded[which] = !unfolded[which]),
    )}
    <Button
      small
      class="quiet-btn"
      aria-haspopup="dialog"
      aria-label={check}
      onclick={() => (dialog = { saved: rows })}
      data-builtin-check={which}>{t("Check")}</Button
    >
  </div>
  {#if unfolded[which]}
    <div class="builtin" id="strategies-{which}" data-strategies-builtin>
      {#each rows as row (row.id)}
        {#if row.text}
          <details data-strategy-row={row.id}>
            <summary class="line">
              <span class="chev"><ChevronRight size={14} /></span>
              {@render told(row)}
            </summary>
            <pre>{row.text}</pre>
          </details>
        {:else}
          <div class="line" data-strategy-row={row.id}>{@render told(row)}</div>
        {/if}
      {/each}
    </div>
  {/if}
{/snippet}

{#snippet builtins()}
  {@render builtin("sites", t("Built-in for sites: {n}"), t("Check the built-in ones for sites"))}
  {@render builtin("quic", t("Built-in for QUIC: {n}"), t("Check the built-in ones for QUIC"))}
{/snippet}

{#snippet unloaded(text: string)}
  <div class="refusal" role="alert">
    {text}
    <Button small class="quiet-btn" onclick={() => void retry()}>{t("Try again")}</Button>
  </div>
{/snippet}

<svelte:document
  onfocusin={(event) => {
    if (event.target !== owed?.was) owed = null;
  }}
/>

<section class="sec" bind:this={section} aria-labelledby="strategies-title" data-strategies>
  <div class="top">
    <div class="title">
      <h3 id="strategies-title">
        <button
          type="button"
          class="title-fold"
          aria-expanded={open}
          aria-controls={open ? "strategies-body" : undefined}
          onclick={() => (strategyPrefs.current.open = !open)}
          data-strategies-fold
        >
          <span class="chev" class:open><ChevronRight size={16} /></span>
          {t("Bypass strategies")}
        </button>
      </h3>
      <p data-strategies-about>
        {#if (open || !strategies.loaded) && ordered}
          {t(
            "For a new domain the tunnel tries them from top to bottom. It remembers what worked and uses it right away after that",
          )}
        {:else if open || !strategies.loaded}
          {t("The tunnel tries your new strategies first and remembers what worked")}
        {:else}
          {t("Yours: {n} · built-in: {m}")
            .replace("{n}", String(groups.own.length))
            .replace("{m}", String(groups.sites.length + groups.quic.length))}
        {/if}
      </p>
      {#if open && ordered}
        <button type="button" class="auto" onclick={() => void automatic()} data-order-auto>
          {t("Back to the automatic order")}
        </button>
      {/if}
    </div>
    <div class="top-acts">
      <Button
        small
        class="add-btn find-btn"
        aria-haspopup="dialog"
        onclick={() => openFind(tunnels.find(({ enable }) => enable)?.id)}
        data-strategies-find>{t("Find")}</Button
      >
      <Button
        small
        class="primary add-btn"
        aria-haspopup="dialog"
        onclick={() => {
          refused = "";
          dialog = { saved: [] };
        }}
        data-strategies-add>{t("Add")}</Button
      >
    </div>
  </div>

  <div class="said" role="status">{said}</div>
  <div class="said" aria-live="polite">{search.news ? hunt : ""}</div>

  {#if hunt}
    <div class="hunt" data-search-line>
      <span>{hunt}</span>
      <div class="hunt-acts">
        <Button
          small
          class="hunt-btn"
          aria-haspopup="dialog"
          onclick={() => search.openLast()}
          data-search-open>{t("Open")}</Button
        >
        {#if search.running}
          <Button
            small
            class="hunt-btn"
            inactive={search.busy}
            aria-disabled={search.busy}
            onclick={() => void stopSearch()}
            data-search-stop>{t("Stop")}</Button
          >
        {/if}
      </div>
    </div>
  {/if}
  {#if search.problem && !search.finding}
    <div class="refusal" role="alert">{search.refusal(tunnels)}</div>
  {/if}

  {#if refused}
    <div class="refusal" role="alert" data-add-refused>{refused}</div>
  {/if}
  {#if ordering.failed}
    <div class="refusal" role="alert" data-order-refused>
      {t("The order was not saved. {reason}").replace("{reason}", () => ordering.failed)}
    </div>
  {/if}

  {#if open}
    <div id="strategies-body" class:placing={groups.own.length > 0}>
      {#if strategies.loaded}
        {#if groups.own.length > 0}
          <ul data-strategies-own>
            {#each line as { key, item: row } (key)}
              {#if row}
                <OwnStrategy
                  {row}
                  running={strategies.running}
                  {busy}
                  failure={failure.key === key ? failure.text : ""}
                  oncheck={() => (dialog = { saved: [row] })}
                  onremove={() => void remove(key, row)}
                  onupload={(wanted, file) => void upload(key, row, wanted, file)}
                  onstep={(by) => void step(row.name, by)}
                  ondrop={(moved, edge) => drop(moved, row.name, edge)}
                />
              {:else}
                <li
                  class="builtins"
                  data-strategies-builtins
                  use:draggable={{
                    data: { key: BUILT_IN },
                    scope: "strategy-order",
                    handle: ".grip",
                    chip: () => ({ parts: [t("Built-in strategies")] }),
                  }}
                  use:droppable={{
                    data: { key: BUILT_IN },
                    scope: "strategy-order",
                    canDrop: (source: { key: string }) => source.key !== BUILT_IN,
                    onDrop: (source: { key: string }, _target, edge) =>
                      drop(source.key, BUILT_IN, edge),
                  }}
                >
                  <div class="builtins-head">
                    <OrderGrip
                      label={t("Move the built-in strategies")}
                      item={BUILT_IN}
                      onstep={(by) => void step(BUILT_IN, by)}
                    />
                    <div class="builtins-told">
                      <div class="builtins-title">
                        {t("Built-in strategies: {n}").replace(
                          "{n}",
                          String(groups.sites.length + groups.quic.length),
                        )}
                      </div>
                      {#if below}
                        <div class="about">
                          {t(
                            "The strategies below are tried only if the built-in ones did not open the domain",
                          )}
                        </div>
                      {/if}
                    </div>
                  </div>
                  {@render builtins()}
                </li>
              {/if}
            {/each}
          </ul>
        {:else}
          <p class="empty" data-strategies-empty>
            {t(
              "Found a strategy in a chat, on a forum or in an old nfqws2 config? Add it here and the tunnel will try it first.",
            )}
          </p>
          {@render builtins()}
        {/if}
      {/if}

      {#if strategyFiles.list.length > 0}
        {@render fold(
          t("Files: {n}").replace("{n}", String(strategyFiles.list.length)),
          showFiles,
          "strategies-files",
          () => {
            showFiles = !showFiles;
            if (showFiles) void loadStrategies(true, true);
          },
        )}
        {#if showFiles}
          <ul class="files" id="strategies-files" data-strategies-files>
            {#each files as { key, item: file } (key)}
              <li data-strategy-file={file.name}>
                <div class="file">
                  <div class="file-name">{file.name}</div>
                  <div class="file-about">{uploaded(file)}</div>
                  <div class="file-about">
                    {file.usedBy.length
                      ? t("Needed by: {names}").replace("{names}", () => file.usedBy.join(", "))
                      : t("Not used")}
                  </div>
                  {#if failure.key === key}
                    <div class="failure" role="alert">{failure.text}</div>
                  {/if}
                </div>
                <Button
                  small
                  class="quiet-btn"
                  inactive={busy}
                  aria-label={t("Delete the file {name}").replace("{name}", () => file.name)}
                  onclick={() => void removeFile(key, file)}
                  data-strategy-delete>{t("Delete")}</Button
                >
              </li>
            {/each}
          </ul>
        {/if}
      {/if}
    </div>
  {/if}
  {#if strategies.failed}
    {@render unloaded(t("Could not load strategies"))}
  {:else if strategyFiles.failed}
    {@render unloaded(t("Could not load files"))}
  {/if}
</section>

{#if dialog}
  <AddStrategiesDialog
    saved={dialog.saved}
    onclose={() => (dialog = null)}
    onadded={(names, focus) => void added(names, focus)}
    onrefused={notAdded}
  />
{/if}

{#if search.finding}
  <FindStrategiesDialog
    {tunnels}
    onclose={() => void closeFind()}
    onadded={(names, focus) => void added(names, focus)}
    onrefused={notAdded}
  />
{/if}

<style>
  .sec {
    margin-top: 1rem;
    border-radius: 10px;
    background: var(--bg-light);
    overflow: hidden;
  }
  ul {
    margin: 0;
    padding: 0;
    list-style: none;
  }
  .top {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px 12px;
    padding: 12px 14px;
  }
  .title {
    position: relative;
    flex: 1 1 12rem;
    min-width: 0;
  }
  h3 {
    margin: 0;
    font-size: 1.05rem;
    font-weight: 600;
  }
  .title-fold {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 0;
    border: 0;
    background: none;
    color: inherit;
    font: inherit;
    text-align: left;
    cursor: pointer;
  }
  .title-fold::after {
    content: "";
    position: absolute;
    inset: 0;
    border-radius: 6px;
  }
  .title-fold:focus-visible {
    outline: none;
  }
  .title-fold:focus-visible::after {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }
  .title p {
    margin: 2px 0 0 28px;
    color: var(--text-2);
    font-size: 0.85rem;
    line-height: 1.35;
  }
  .sec :global(.add-btn) {
    flex: none;
    padding: 0.4rem 0.9rem;
    font-size: 0.9rem;
  }
  .sec :global(.quiet-btn) {
    flex: none;
    padding: 0.3rem 0.7rem;
    font-size: 0.85rem;
  }
  .empty {
    margin: 0;
    padding: 12px 14px;
    border-top: 1px solid var(--border-light);
    color: var(--text-2);
    font-size: 0.9rem;
    line-height: 1.4;
  }
  .said {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip-path: inset(50%);
    white-space: nowrap;
  }
  .hunt {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 6px 12px;
    padding: 8px 14px;
    border-top: 1px solid var(--border-light);
    font-size: 0.9rem;
    line-height: 1.35;
    overflow-wrap: anywhere;
  }
  .top-acts,
  .hunt-acts {
    display: flex;
    gap: 8px;
  }
  .sec :global(:is(.find-btn, .hunt-btn)),
  .sec :global(:is(.find-btn, .hunt-btn):hover) {
    border-color: var(--bg-light-extra);
    background: var(--bg-light-extra);
    color: var(--text);
  }
  .sec :global(:is(.find-btn, .hunt-btn):not(.inactive):hover) {
    background: color-mix(in oklab, var(--text) 10%, var(--bg-light-extra));
  }
  .sec :global(.hunt-btn) {
    padding: 0.3rem 0.7rem;
    font-size: 0.85rem;
  }
  .refusal {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 8px 14px;
    border-top: 1px solid var(--border-light);
    color: var(--red);
    font-size: 0.9rem;
  }
  .failure {
    color: var(--red);
    font-size: 0.85rem;
    overflow-wrap: anywhere;
  }
  .fold {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    padding: 10px 14px 10px calc(var(--edge, 42px) - 28px);
    border: 0;
    border-top: 1px solid var(--border-light);
    background: none;
    color: var(--text-2);
    font: inherit;
    font-size: 0.9rem;
    text-align: left;
    cursor: pointer;
  }
  .fold-line {
    display: flex;
    align-items: center;
    padding-right: 14px;
    border-top: 1px solid var(--border-light);
  }
  .fold-line .fold {
    flex: 1;
    width: auto;
    min-width: 0;
    padding-right: 0;
    border-top: 0;
  }
  .fold:hover {
    color: var(--text);
  }
  .fold:focus-visible,
  summary:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }
  .chev {
    display: inline-flex;
    flex: none;
    color: var(--text-2);
    transition: transform 0.15s;
  }
  .chev.open,
  details[open] .chev {
    transform: rotate(90deg);
  }
  :is(.fold, .title-fold) .chev {
    justify-content: center;
    width: 20px;
  }
  #strategies-body {
    --edge: 42px;
  }
  #strategies-body.placing {
    --edge: 64px;
  }
  .builtin {
    padding: 0 14px 10px calc(var(--edge) - 28px);
  }
  .files {
    padding: 0 14px 10px var(--edge);
  }
  .line {
    display: grid;
    grid-template-columns: 20px 6.5rem minmax(0, 1fr);
    align-items: baseline;
    gap: 0 8px;
    padding: 5px 0;
    font-size: 0.9rem;
    line-height: 1.35;
  }
  summary {
    list-style: none;
    cursor: pointer;
  }
  summary::-webkit-details-marker {
    display: none;
  }
  .line .chev {
    align-self: start;
    align-items: center;
    justify-self: center;
    height: 1.35em;
  }
  .label {
    grid-column: 2;
  }
  .about,
  .file-about {
    color: var(--text-2);
    font-size: 0.85rem;
    line-height: 1.35;
    overflow-wrap: anywhere;
    text-wrap: pretty;
  }
  pre {
    margin: 2px 0 8px 28px;
    padding: 8px 10px;
    border-radius: 8px;
    background: var(--bg-medium);
    font-family: var(--font-mono);
    font-size: 0.8rem;
    line-height: 1.5;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }
  .auto {
    position: relative;
    z-index: 1;
    margin: 4px 0 0 28px;
    padding: 0;
    border: 0;
    background: none;
    color: var(--accent);
    font: inherit;
    font-size: 0.85rem;
    cursor: pointer;
  }
  .auto:hover {
    text-decoration: underline;
  }
  .auto:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
    border-radius: 4px;
  }
  .builtins {
    border-top: 1px solid var(--border-light);
    background: var(--bg-medium);
  }
  .builtins-head {
    display: grid;
    grid-template-columns: 24px minmax(0, 1fr);
    align-items: center;
    gap: 0 36px;
    padding: 10px 14px 10px 4px;
  }
  .builtins-title {
    font-size: 0.95rem;
  }
  .builtins pre {
    background: var(--bg-dark);
  }
  .files li {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 6px 0;
  }
  .file {
    flex: 1;
    min-width: 0;
  }
  .file-name {
    font-size: 0.9rem;
    overflow-wrap: anywhere;
  }
  @media (max-width: 700px) {
    .top-acts {
      flex: 1 1 100%;
    }
    .line {
      grid-template-columns: 20px minmax(0, 1fr);
    }
    .about {
      grid-column: 2;
    }
  }
</style>
