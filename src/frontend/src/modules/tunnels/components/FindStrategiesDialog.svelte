<script lang="ts">
  import { onDestroy, onMount, tick, untrack } from "svelte";

  import Button from "../../../components/ui/Button.svelte";
  import Checkbox from "../../../components/ui/Checkbox.svelte";
  import GenericDialog from "../../../components/ui/GenericDialog.svelte";
  import { locale, t } from "../../../data/locale.svelte";
  import { addPicked, keepFocus, pressGuard } from "../dialog-guards.svelte";
  import { ownRows, strategies } from "../strategies.svelte";
  import { hostOf } from "../strategy-check.svelte";
  import { search, slows, type Find, type SearchTunnel } from "../strategy-search.svelte";
  import OtherCheck from "./OtherCheck.svelte";
  import StrategyCandidate from "./StrategyCandidate.svelte";
  import StrategyFootNotes from "./StrategyFootNotes.svelte";

  import "./strategies-dialog.css";

  import { ChevronRight } from "../../../components/ui/icons";
  import type { StrategySet } from "../../../types";
  import { HttpError } from "../../../utils/fetcher";
  import { reasonText, refusesTunnel } from "../strategies";
  import {
    alikeText,
    cellView,
    lastSearch,
    leftText,
    namesItself,
    nextSet,
    searchLine,
    searchResult,
  } from "../strategy-check-text";

  type Props = {
    tunnels: SearchTunnel[];
    onclose: () => void;
    onadded: (names: string[], open: boolean) => void;
    onrefused: (error: unknown) => void;
  };

  let { tunnels, onclose, onadded, onrefused }: Props = $props();

  const uid = $props.id();
  let siteField = $state<HTMLInputElement>();
  let list = $state<HTMLElement>();
  let buttons = $state<HTMLElement>();
  let badSite = $state(false);
  let tcpSet = $state<StrategySet>("quick");
  let shown = true;

  const sets = $derived<{ value: StrategySet; label: string; about: string }[]>([
    {
      value: "quick",
      label: t("Quick"),
      about: t("the well-known strategies, about 1 to 12 min"),
    },
    {
      value: "full",
      label: t("Full"),
      about: t("thousands of variants, about 11 min to 2 hours"),
    },
  ]);

  const nameOf = (tunnel: string) => tunnels.find(({ id }) => id === tunnel)?.name ?? "";
  const through = $derived(tunnels.length > 1 ? nameOf(search.tunnel) : "");
  $effect(() => search.keepTo(tunnels));

  const families = $derived(search.families);
  const count = $derived(search.found.length);
  const ticked = $derived(new Set(search.chosen.map((c) => c.n)));
  const problems = $derived(search.nameProblems());
  const overQuic = $derived(search.set === "quic");
  const locked = $derived(search.running || search.busy);
  const mainOff = $derived(search.running ? search.busy : !search.canStart || search.unread);
  const next = $derived.by(() => {
    const { check, finds, apart } = search;
    if (!check || !search.ended || finds.id !== check.id || !finds.set) return null;
    const set = nextSet(check, finds.set);
    if (!set) return null;
    const about = set === "full" ? t("A full search tries more, about 11 min to 2 hours") : "";
    const labels = {
      quick: apart ? t("Search over HTTPS for {site}") : t("Search over HTTPS"),
      quic: apart ? t("Search over QUIC for {site}") : t("Search over QUIC"),
      full: apart ? t("Run a full search for {site}") : t("Run a full search"),
    };
    return { set, about, label: labels[set].replace("{site}", () => finds.site) };
  });

  const summary = $derived.by(() => {
    const { check, finds, apart } = search;
    if (check && search.running) return searchLine(check, count, t);
    if (!check && count === 0) return "";
    const { tunnel = "" } = check ?? finds;
    const way = tunnel === search.tunnel ? "" : nameOf(tunnel);
    if (!check) {
      const last = lastSearch(finds.site, apart && finds.set === "quic", t, way);
      return `${last}: ${t("{n} found").replace("{n}", String(count))}`;
    }
    const text = searchResult(check, t);
    const whole = namesItself(check);
    if (!apart || (whole && !way)) return text;
    const { host, quic } = check.sites[0];
    const overQuic = !whole && (!!quic || finds.set === "quic");
    return `${lastSearch(host, overQuic, t, way)}. ${text}`;
  });

  const said = $derived.by(() => {
    const { check } = search;
    if (search.silent) return t("The router does not answer, still asking");
    if (!check || !search.running || check.total === 0) return summary;
    const tenths = Math.floor(10 * search.progress.part);
    const checked = t("Checked: {n}%").replace("{n}", String(tenths * 10));
    return count > 0 ? `${checked}, ${t("{n} found").replace("{n}", String(count))}` : checked;
  });

  const notes = $derived.by(() => {
    if (search.running) {
      const left = search.silent ? "" : leftText(search.check?.leftS ?? 0, t);
      return [
        left,
        t("The running tunnel is not touched"),
        t("This window can be closed, the search goes on"),
        count > 0 ? t("To add what was found, stop the search") : "",
      ];
    }
    if (count === 0) return [t("The running tunnel is not touched")];
    return strategies.running && ticked.size > 0 && search.fits
      ? [
          t("After the add the tunnel restarts, connections open through it will drop"),
          t("Domains with no strategy try it at their next visit"),
        ]
      : [];
  });

  const owned = $derived(ownRows());
  let read = untrack(() => owned);
  $effect(() => {
    if (owned === read) return;
    read = owned;
    void search.refresh();
  });

  const { hold, forgetKey, meant } = pressGuard(() => search.running);
  keepFocus(
    () => families,
    () => list,
  );

  const mainButton = () => buttons?.querySelector<HTMLElement>("[data-find-button]");

  onMount(() => {
    void tick().then(() => (search.running ? mainButton() : siteField)?.focus());
  });
  onDestroy(() => (shown = false));

  const looks = $derived([search.running, search.other?.id]);
  $effect(() => {
    void looks;
    if (document.activeElement === document.body) mainButton()?.focus({ preventScroll: true });
  });

  function pick(set: StrategySet) {
    if (set === "quic") tcpSet = search.set;
    search.set = set;
  }

  async function start() {
    const asked = search.tunnel;
    await search.start();
    const { problem } = search;
    if (!(problem instanceof HttpError && refusesTunnel(problem.message))) return;
    search.keepTo(tunnels.filter(({ id }) => id !== asked));
  }

  function begin() {
    if (!search.canStart || search.unread) return;
    badSite = hostOf(search.site) === "";
    if (badSite) return siteField?.focus();
    mainButton()?.focus({ preventScroll: true });
    void start();
  }

  function press(event: MouseEvent) {
    if (!meant(event)) return;
    if (search.running) void search.stop();
    else begin();
  }

  function again(event: MouseEvent, set: StrategySet) {
    if (!meant(event)) return;
    search.site = search.finds.site;
    search.set = set;
    begin();
  }

  async function add(event: MouseEvent) {
    if (!meant(event)) return;
    await addPicked(search, { shown: () => shown, list: () => list, onadded, onrefused });
  }

  const titleOf = (c: Find) => t("Strategy #{n}").replace("{n}", String(c.n));
  const scoreOf = (c: Find) =>
    cellView(
      { state: "end", opened: c.opened, tried: c.tried },
      { state: "closed", opened: 0, tried: 0 },
      false,
      t,
    );
</script>

{#snippet choice(group: string, set: StrategySet, label: string, about: string, checked: boolean)}
  <label class="set">
    <input type="radio" name="{uid}-{group}" value={set} {checked} onchange={() => pick(set)} />
    <span>{label}<span class="muted set-about">{about}</span></span>
  </label>
{/snippet}

<svelte:window onkeyupcapture={forgetKey} />

<GenericDialog
  open={true}
  title={t("Find strategies")}
  maxWidth={720}
  contentClass="strategies-dialog"
  on:close={onclose}
>
  <div slot="body" class="fields" data-find-strategies>
    <fieldset disabled={locked}>
      <div>
        <label class="cap" for="{uid}-site">{t("Which site to open")}</label>
        <input
          id="{uid}-site"
          class="add-site site"
          type="text"
          inputmode="url"
          enterkeyhint="go"
          autocomplete="off"
          autocapitalize="off"
          spellcheck="false"
          placeholder="youtube.com"
          aria-invalid={badSite || undefined}
          aria-describedby={badSite ? `${uid}-bad` : undefined}
          bind:this={siteField}
          value={search.site}
          oninput={(event) => {
            search.site = event.currentTarget.value;
            badSite = false;
          }}
          onkeydown={(event) => {
            if (event.key !== "Enter" || event.isComposing) return;
            event.preventDefault();
            if (!event.repeat) begin();
          }}
        />
        {#if badSite}
          <div class="bad line" id="{uid}-bad" role="alert">
            {t("This is not a site name. Type it like youtube.com")}
          </div>
        {/if}
      </div>
      <div role="radiogroup" aria-labelledby="{uid}-proto">
        <span class="cap" id="{uid}-proto">{t("Protocol")}</span>
        {@render choice("proto", tcpSet, "HTTPS (TCP)", "", !overQuic)}
        {@render choice(
          "proto",
          "quic",
          "QUIC (HTTP/3)",
          t("about 100 strategies, about 1 to 6 min"),
          overQuic,
        )}
      </div>
      {#if !overQuic}
        <div role="radiogroup" aria-labelledby="{uid}-set">
          <span class="cap" id="{uid}-set">{t("How to search")}</span>
          {#each sets as { value, label, about } (value)}
            {@render choice("set", value, label, about, search.set === value)}
          {/each}
        </div>
      {/if}
    </fieldset>

    {#if through}
      <div class="muted" data-through>
        {t("Through the tunnel {tunnel}").replace("{tunnel}", () => through)}
      </div>
    {/if}
    <OtherCheck check={search.other} busy={search.busy} onstop={() => void search.stop()} />
    <div class="unseen" role="status" data-said>{said}</div>

    {#if summary}
      <div bind:this={list}>
        <div class="sum">
          <span data-search-summary>
            {#if search.running}<span class="ring spin" aria-hidden="true"></span>{/if}
            {summary}
          </span>
        </div>
        {#if search.running}
          <progress aria-hidden="true" max="1" value={search.progress.part}></progress>
        {/if}
        {#if next}
          {@const { set, about, label } = next}
          <div class="offer" data-next-search={set}>
            {#if about}<span class="muted">{about}</span>{/if}
            <Button
              small
              type="button"
              class="small-btn"
              inactive={!search.idle || !!search.other}
              aria-disabled={!search.idle || !!search.other}
              onclick={(event) => again(event, set)}
              {...hold}>{label}</Button
            >
          </div>
        {/if}
        {#if count > 0}
          <table>
            <thead>
              <tr>
                <th class="k" scope="col"><span class="unseen">{t("Take it")}</span></th>
                <th scope="col"><span class="unseen">{t("Strategy")}</span></th>
                <th class="c score" scope="col">{t("Opened")}</th>
              </tr>
            </thead>
            <tbody>
              {#each families as { family, rows, hidden, open } (family)}
                {#each rows as c, i (c.n)}
                  {@const fresh = c.state === "ok"}
                  {@const score = scoreOf(c)}
                  <tr
                    class:off={!fresh}
                    class:alike={i > 0}
                    data-candidate={c.n}
                    data-state={c.state}
                    data-family={family}
                  >
                    <td class="k">
                      <label class="tick">
                        <Checkbox
                          checked={ticked.has(c.n)}
                          disabled={!fresh}
                          ariaLabel={fresh ? search.nameOf(c) : titleOf(c)}
                          on:change={() => search.toggle(c.n)}
                        />
                      </label>
                    </td>
                    <td>
                      <StrategyCandidate
                        picks={search}
                        {c}
                        named={fresh}
                        title={titleOf(c)}
                        mark={fresh ? search.markOf(c, problems) : ""}
                        invalid={problems.has(c.n) || search.failure?.n === c.n}
                      />
                      {#if slows(c)}
                        <div class="line warn" data-slows>{t("slows down loading")}</div>
                      {/if}
                      {#if !fresh}
                        <div class="line">{reasonText("same", c.same, "", t)}</div>
                      {/if}
                      {#if i === 0 && hidden > 0}
                        <button
                          type="button"
                          class="fold"
                          aria-expanded={open}
                          onclick={() => search.unfold(family)}
                        >
                          <span class="chev" class:open><ChevronRight size={13} /></span>
                          {alikeText(hidden, t, locale.current)}
                        </button>
                      {/if}
                    </td>
                    <td class="c">
                      <span class={score.tone}>{score.text}</span>
                      <div class="muted">{c.ms} {t("ms")}</div>
                    </td>
                  </tr>
                {/each}
              {/each}
            </tbody>
          </table>
        {/if}
      </div>
    {/if}
  </div>

  <div slot="actions" class="foot">
    <StrategyFootNotes
      id="{uid}-notes"
      picks={search}
      problem={search.refusal(tunnels)}
      running={search.running}
      silent={search.silent}
      {notes}
    />
    <div class="buttons" bind:this={buttons}>
      {#if count > 0 || search.running}
        <Button
          type="button"
          class={ticked.size > 0 && !search.running && !search.apart ? "primary" : ""}
          inactive={!search.canAdd}
          aria-disabled={!search.canAdd}
          aria-describedby="{uid}-notes"
          onclick={(event) => void add(event)}
          {...hold}
          data-add-button
          >{search.running || ticked.size === 0
            ? t("Add")
            : t("Add {n}").replace("{n}", String(ticked.size))}</Button
        >
      {/if}
      <Button
        type="button"
        class={!search.running && (count === 0 || search.apart) ? "primary" : ""}
        inactive={mainOff}
        aria-disabled={mainOff}
        aria-describedby="{uid}-notes"
        onclick={press}
        {...hold}
        data-find-button
        >{search.running
          ? t("Stop")
          : summary && !search.apart
            ? t("Find again")
            : t("Find")}</Button
      >
    </div>
  </div>
</GenericDialog>

<style>
  fieldset {
    display: flex;
    flex-direction: column;
    gap: 1rem;
    min-width: 0;
    margin: 0;
    padding: 0;
    border: 0;
  }
  fieldset:disabled {
    opacity: 0.6;
  }
  .site {
    width: min(100%, 20rem);
  }
  .set {
    display: flex;
    align-items: baseline;
    gap: 8px;
    padding: 4px 0;
    cursor: pointer;
  }
  fieldset:disabled .set {
    cursor: default;
  }
  .set input {
    flex: none;
    margin: 0;
    accent-color: var(--accent);
  }
  .set-about {
    display: block;
  }
  progress {
    display: block;
    width: 100%;
    height: 4px;
    margin-bottom: 8px;
    border: 0;
    border-radius: 2px;
    background: var(--bg-light-extra);
    appearance: none;
    overflow: hidden;
  }
  progress::-webkit-progress-bar {
    background: var(--bg-light-extra);
  }
  progress::-webkit-progress-value {
    background: var(--accent);
  }
  progress::-moz-progress-bar {
    background: var(--accent);
  }
  .offer {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px 12px;
  }
  .offer :global(.small-btn) {
    flex: 0 1 auto;
    min-width: 0;
    white-space: normal;
    overflow-wrap: anywhere;
  }
  .score {
    width: 76px;
  }
  .alike td {
    border-top-style: dashed;
  }
  .alike td:first-child {
    border-top-color: transparent;
  }
  .fold {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    margin-top: 2px;
    padding: 3px 0;
    border: 0;
    background: none;
    color: var(--text-2);
    font: inherit;
    font-size: 0.85rem;
    cursor: pointer;
  }
  .fold:hover {
    color: var(--text);
  }
  .fold:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 1px;
  }
  .chev {
    display: inline-flex;
    transition: transform 0.15s;
  }
  .chev.open {
    transform: rotate(90deg);
  }
</style>
