<script lang="ts">
  import { getContext, tick } from "svelte";

  import Button from "../../../components/ui/Button.svelte";
  import Checkbox from "../../../components/ui/Checkbox.svelte";
  import GenericDialog from "../../../components/ui/GenericDialog.svelte";
  import SearchClear from "../../../components/ui/SearchClear.svelte";
  import Select from "../../../components/ui/Select.svelte";
  import { t } from "../../../data/locale.svelte";
  import { GROUPS_STORE_CONTEXT, groupTitle, type GroupsStore } from "../groups.svelte";

  import { Search } from "../../../components/ui/icons";
  import { RULE_TYPES } from "../../../types";
  import { toast } from "../../../utils/events";
  import { cutToBytes } from "../../../utils/rule-comment";

  type Props = {
    open: boolean;
    groupId: string;
    ruleId: string | null;
    onclose: () => void;
  };

  let { open, groupId, ruleId, onclose }: Props = $props();

  const store = getContext<GroupsStore>(GROUPS_STORE_CONTEXT);

  let chosen = $state.raw<ReadonlySet<string>>(new Set());
  let query = $state("");
  let commenting = $state(false);
  let comment = $state("");
  let cut = $state(false);
  let searchField = $state<HTMLInputElement>();
  let commentField = $state<HTMLTextAreaElement>();
  let undecided = $state(false);
  let actions = $state<HTMLElement>();

  $effect(() => {
    if (!open) return;
    chosen = new Set(ruleId === null ? [] : [ruleId]);
    query = "";
    commenting = false;
    const typing = matchMedia("(hover: hover)").matches;
    void tick().then(() =>
      (typing ? searchField : searchField?.closest<HTMLElement>("[role=dialog]"))?.focus(),
    );
  });

  const group = $derived(store.data.find((g) => g.id === groupId));
  const rules = $derived(open ? (group?.rules ?? []) : []);
  const shown = $derived.by(() => {
    const text = query.trim().toLowerCase();
    return rules.filter((rule) =>
      [rule.rule, rule.comment ?? ""].some((field) => field.toLowerCase().includes(text)),
    );
  });
  const allShown = $derived(shown.length > 0 && shown.every((rule) => chosen.has(rule.id)));
  const targets = $derived(
    store.data.flatMap((g, i) =>
      g.id === groupId ? [] : [{ value: g.id, label: groupTitle(g), tag: `#${i + 1}` }],
    ),
  );

  const typeLabel = (type: string) => RULE_TYPES.find((o) => o.value === type)?.label ?? type;

  function choose(ids: string[], on: boolean) {
    const next = new Set(chosen);
    for (const id of ids) {
      if (on) next.add(id);
      else next.delete(id);
    }
    chosen = next;
  }

  function moveTo(id: string) {
    const target = store.data.find((g) => g.id === id);
    if (!target) return;
    const moved = store.moveRules(groupId, chosen, id);
    if (moved === 0) return;
    toast.success(
      t("Moved to «{group}»: {n}")
        .replace("{n}", String(moved))
        .replace("{group}", () => groupTitle(target)),
    );
    onclose();
  }

  function startComment() {
    const now = new Set(rules.filter((r) => chosen.has(r.id)).map((r) => r.comment ?? ""));
    undecided = now.size > 1;
    comment = undecided ? "" : ([...now][0] ?? "");
    cut = false;
    commenting = true;
    void tick().then(() => commentField?.focus());
  }

  function onComment(event: Event & { currentTarget: HTMLTextAreaElement }) {
    const typed = event.currentTarget.value;
    undecided = false;
    comment = cutToBytes(typed);
    cut = comment !== typed;
    if (cut) event.currentTarget.value = comment;
  }

  function backToList() {
    commenting = false;
    void tick().then(() => actions?.querySelector("button")?.focus());
  }

  function onEscape(event: KeyboardEvent) {
    if (!commenting) return;
    event.preventDefault();
    backToList();
  }

  function clearComments() {
    undecided = false;
    submit();
  }

  function submit() {
    if (!commenting || undecided) return;
    store.setRulesComment(groupId, chosen, comment);
    onclose();
  }
</script>

<GenericDialog
  {open}
  title={t("Rules of the group {name}").replace("{name}", () => (group ? groupTitle(group) : ""))}
  maxWidth={640}
  onescape={onEscape}
  on:close={onclose}
  on:submit={submit}
>
  <div slot="body">
    <div class="head">
      <label class="search">
        <Search size={16} aria-hidden="true" />
        <input
          type="search"
          bind:this={searchField}
          bind:value={query}
          placeholder={t("Rule or comment")}
          aria-label={t("Rule or comment")}
          onkeydown={(e) => {
            if (e.key === "Enter") e.preventDefault();
          }}
        />
        <SearchClear bind:value={query} />
      </label>
      <div class="all">
        <label class="all-pick" class:off={shown.length === 0}>
          <Checkbox
            checked={allShown}
            disabled={shown.length === 0}
            on:change={(e) =>
              choose(
                shown.map((rule) => rule.id),
                e.detail.checked,
              )}
          />
          <span>{t("Select all shown")}</span>
        </label>
        <span class="note" role="status">
          {t("Selected: {n}").replace("{n}", String(chosen.size))}
        </span>
      </div>
    </div>
    <div class="rules">
      {#each shown as rule (rule.id)}
        <label class="rule-pick">
          <Checkbox
            checked={chosen.has(rule.id)}
            on:change={(e) => choose([rule.id], e.detail.checked)}
          />
          <span class="pattern" title={rule.rule}>{rule.rule || "…"}</span>
          <span class="type">{typeLabel(rule.type)}</span>
          {#if rule.comment}<span class="comment" title={rule.comment}>{rule.comment}</span>{/if}
        </label>
      {:else}
        <p class="none">{t("No matches found")}</p>
      {/each}
    </div>
  </div>

  <div slot="actions" class="actions" bind:this={actions}>
    {#if commenting}
      <textarea
        rows="2"
        enterkeyhint="done"
        bind:this={commentField}
        value={comment}
        oninput={onComment}
        onkeydown={(e) => {
          if (e.key !== "Enter" || e.isComposing) return;
          e.preventDefault();
          submit();
        }}
        placeholder={undecided ? t("The comments differ") : t("Comment")}
        aria-label={t("Comment")}
        aria-describedby="rules-comment-hint"
      ></textarea>
      <span class="note" id="rules-comment-hint">
        {(cut
          ? t("Up to 256 bytes")
          : undecided
            ? ""
            : t("For {n} selected; an empty field removes the comment")
        ).replace("{n}", String(chosen.size))}
      </span>
      {#if undecided}
        <Button type="button" onclick={clearComments}>{t("Remove comments")}</Button>
      {/if}
      <span class="pair">
        <Button type="button" onclick={backToList}>{t("Cancel")}</Button>
        <Button type="submit" class="primary" disabled={chosen.size === 0 || undecided}>
          {t("Apply")}
        </Button>
      </span>
    {:else}
      <Button type="button" disabled={chosen.size === 0} onclick={startComment}>
        {t("Comment…")}
      </Button>
      <Select
        options={targets}
        selected=""
        ariaLabel={t("Move to…")}
        disabled={chosen.size === 0 || targets.length === 0}
        onValueChange={moveTo}
      >
        {#snippet closed()}{t("Move to…")}{/snippet}
      </Select>
    {/if}
  </div>
</GenericDialog>

<style>
  .head {
    position: sticky;
    top: 0;
    z-index: 1;
    display: flex;
    flex-direction: column;
    gap: 0.6rem;
    padding-bottom: 0.5rem;
    background: var(--bg-dark);
  }

  .search {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    min-height: 2.5rem;
    padding: 0 0.75rem;
    border: 1px solid var(--border-light);
    border-radius: 0.6rem;
    color: var(--text-2);
  }

  .search:focus-within {
    border-color: var(--accent);
  }

  .search input {
    flex: 1 1 auto;
    min-width: 0;
    background: none;
    border: 0;
    outline: none;
    color: var(--text);
    font: inherit;
    font-size: 1rem;
  }

  .all {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.6rem;
    padding-right: 0.6rem;
  }

  .all .note {
    flex: none;
  }

  .all-pick,
  .rule-pick {
    display: grid;
    grid-template-columns: auto minmax(0, 1fr) auto;
    align-items: center;
    column-gap: 0.6rem;
    padding: 0.4rem 0.6rem;
    cursor: pointer;
  }

  .all-pick.off {
    opacity: 0.5;
  }

  .rule-pick {
    min-height: 1.6rem;
    border-radius: 0.4rem;
    content-visibility: auto;
    contain-intrinsic-size: auto 2.4rem;
  }

  .rule-pick:nth-child(odd) {
    background: var(--bg-light);
  }

  .rule-pick:hover {
    background: var(--bg-light-extra);
  }

  .pattern,
  .comment {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .type,
  .comment,
  .note,
  .none {
    font-size: 0.85rem;
    color: var(--text-2);
  }

  .comment {
    grid-column: 2 / -1;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: flex-end;
    gap: 0.6rem;
    width: 100%;
  }

  .pair {
    display: flex;
    gap: 0.6rem;
  }

  .actions > .note {
    flex: 1 1 auto;
  }

  textarea {
    resize: none;
  }

  .actions :global([data-select-trigger]) {
    padding: 0.6rem 0.5rem;
    border: 1px solid color-mix(in oklab, var(--accent) 55%, transparent);
    background: color-mix(in oklab, var(--accent) 22%, var(--bg-light));
    font-weight: 600;
  }
</style>
