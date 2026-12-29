<script lang="ts">
  import { getContext, untrack } from "svelte";

  import Button from "../../../components/ui/Button.svelte";
  import Checkbox from "../../../components/ui/Checkbox.svelte";
  import GenericDialog from "../../../components/ui/GenericDialog.svelte";
  import { locale, t } from "../../../data/locale.svelte";
  import { strategies } from "../../tunnels/strategies.svelte";
  import ExchangeTree, { type TreeGroup, type TreeItem } from "../components/ExchangeTree.svelte";
  import { GROUPS_STORE_CONTEXT, ruleIsBlank, type GroupsStore } from "../groups.svelte";

  import type { Group } from "../../../types";
  import {
    groupKey,
    listKeyOf,
    ownPins,
    pick,
    ruleKeyOf,
    strategyKey,
    writeExchange,
    type FileStrategy,
    type Picks,
  } from "../exchange";
  import { ruleNote, sizeNote, tickedNote, titleOf, urlText } from "../exchange-rows";
  import { loadOwn, ownWithFiles, readDecoys } from "../exchange-strategies";

  import "./exchange-dialog.css";

  type Props = { open: boolean; onclose: () => void };

  let { open, onclose }: Props = $props();

  const store = getContext<GroupsStore>(GROUPS_STORE_CONTEXT);

  let groups = $state.raw<Group[]>([]);
  let left = $state.raw<ReadonlySet<string>>(new Set());
  let own = $state.raw<FileStrategy[]>([]);
  let picks = $state.raw<Picks>(new Set());
  let full = $state(false);
  let reading = $state<"busy" | "failed" | "">("");
  let writing = $state(false);
  let why = $state("");
  let turn = 0;

  const rulesOf = (group: Group) =>
    group.rules.flatMap((rule, r) =>
      ruleIsBlank(rule) || left.has(`${group.id}/${rule.id}`) ? [] : [{ rule, r }],
    );

  const keysOf = (group: Group, g: number) => [
    groupKey(g),
    ...rulesOf(group).map(({ r }) => ruleKeyOf(g, r)),
    ...group.lists.map((_, l) => listKeyOf(g, l)),
  ];

  async function readOwn(ticked = true) {
    const mine = ++turn;
    reading = "busy";
    try {
      await loadOwn();
      if (mine !== turn) return;
      const was = own.map(({ name }) => strategyKey(name));
      own = ownWithFiles();
      const now = own.map(({ name }) => strategyKey(name));
      picks = ticked
        ? pick(picks, now, true)
        : pick(
            picks,
            was.filter((key) => !now.includes(key)),
            false,
          );
      reading = "";
    } catch {
      if (mine === turn) reading = "failed";
    }
  }

  $effect(() => {
    if (!open) return;
    untrack(() => {
      groups = $state.snapshot(store.data) as Group[];
      left = new Set(
        [...store.invalidRules].flatMap(([id, rules]) => rules.map((r) => `${id}/${r}`)),
      );
      own = [];
      picks = new Set(groups.flatMap(keysOf));
      full = false;
      writing = false;
      why = "";
      void readOwn();
    });
    return () => void turn++;
  });

  const taken = $derived(new Set(own.map((s) => s.name).filter((n) => picks.has(strategyKey(n)))));

  const tree = $derived(
    groups.map((group, g): TreeGroup => {
      const rules = rulesOf(group);
      return {
        key: groupKey(g),
        name: titleOf(group, t),
        note: sizeNote({ rules: rules.length, lists: group.lists.length }, t, locale.current),
        items: [
          ...rules.map(({ rule, r }): TreeItem => {
            const key = ruleKeyOf(g, r);
            const bare =
              reading !== "busy" &&
              picks.has(key) &&
              ownPins(rule).some((name) => !taken.has(name));
            return {
              key,
              text: rule.rule,
              note: bare ? t("goes without its strategy") : ruleNote(rule, t),
              tone: bare ? "warn" : undefined,
            };
          }),
          ...group.lists.map((list, l) => ({
            key: listKeyOf(g, l),
            text: urlText(list.url),
            note: t("list"),
          })),
        ],
      };
    }),
  );

  const wantedBy = $derived.by(() => {
    const by = new Map<string, Set<string>>();
    groups.forEach((group, g) =>
      group.rules.forEach((rule, r) => {
        if (!picks.has(ruleKeyOf(g, r))) return;
        for (const name of ownPins(rule)) {
          by.set(name, (by.get(name) ?? new Set()).add(titleOf(group, t)));
        }
      }),
    );
    return by;
  });

  const rows = $derived(
    own.map(({ name }): TreeItem => {
      const wanted = [...(wantedBy.get(name) ?? [])];
      const quic = strategies.rows.find((row) => row.kind === "user" && row.name === name)?.proto;
      return {
        key: strategyKey(name),
        text: name,
        note: [
          quic === "quic" && "QUIC",
          wanted.length > 0 && t("used in {groups}").replace("{groups}", () => wanted.join(", ")),
        ]
          .filter(Boolean)
          .join(" · "),
      };
    }),
  );

  function onpick(keys: string[], on: boolean) {
    const asked = new Set(keys);
    const pinned = on
      ? groups.flatMap((group, g) =>
          group.rules.flatMap((rule, r) => (asked.has(ruleKeyOf(g, r)) ? ownPins(rule) : [])),
        )
      : [];
    const known = new Set(own.map(({ name }) => name));
    picks = pick(
      picks,
      [...keys, ...pinned.filter((name) => known.has(name)).map(strategyKey)],
      on,
    );
  }

  async function submit() {
    if (writing || reading === "busy" || picks.size === 0) return;
    const mine = turn;
    writing = true;
    why = "";
    try {
      const decoys = await readDecoys(
        own.filter(({ name }) => taken.has(name)).flatMap(({ files }) => files),
      );
      if (mine !== turn) return;
      save(JSON.stringify(writeExchange(groups, picks, own, decoys, full)));
      onclose();
    } catch {
      if (mine !== turn) return;
      why = t("Could not read the files of the strategies, try again");
      void readOwn(false);
    } finally {
      writing = false;
    }
  }

  function save(text: string) {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([text], { type: "application/json" }));
    link.download = "config.firc";
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 60_000);
  }
</script>

<GenericDialog
  {open}
  title={t("Export")}
  maxWidth={640}
  contentClass="exchange"
  on:close={onclose}
  on:submit={submit}
>
  <div slot="body" class="parts">
    {#if groups.length === 0 && own.length === 0 && reading === ""}
      <p class="note">{t("There is nothing to export yet")}</p>
    {/if}
    <ExchangeTree groups={tree} strategies={rows} {picks} {onpick} />
    {#if reading === "busy"}
      <p class="note" role="status">{t("Reading the strategies…")}</p>
    {:else if reading === "failed"}
      <p class="note warn" role="alert">
        {t("The strategies of the router could not be read, they will not be in the file")}
        <button type="button" class="link" onclick={() => readOwn()}>{t("Try again")}</button>
      </p>
    {/if}
    <label class="full">
      <Checkbox checked={full} on:change={(e) => (full = e.detail.checked)} />
      <span>
        {t("With interfaces and devices")}
        <span class="note">
          {t(
            "For a copy for this same router. Without it the file holds only rules, lists and strategies",
          )}
        </span>
      </span>
    </label>
  </div>
  <div slot="actions" class="foot">
    <div class="sum">
      <span role="status">{tickedNote(picks, t, locale.current)}</span>
      {#if why}<span class="warn" role="alert">{why}</span>{/if}
    </div>
    <Button type="button" onclick={onclose}>{t("Cancel")}</Button>
    <Button
      type="submit"
      class="primary"
      disabled={writing || reading === "busy" || picks.size === 0}
    >
      {t("Export to a file")}
    </Button>
  </div>
</GenericDialog>

<style>
  .note {
    margin: 0;
    color: var(--text-2);
    font-size: 0.85rem;
  }

  .warn {
    color: var(--yellow-bright);
  }

  .link {
    padding: 0;
    border: 0;
    background: none;
    color: var(--accent);
    font: inherit;
    cursor: pointer;
  }

  .full {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    padding: 0.5rem 0.75rem;
    border: 1px solid var(--bg-light-extra);
    border-radius: 0.5rem;
    line-height: 1.3;
    cursor: pointer;
  }

  .full :global(.checkbox:not([data-checked]) .box) {
    border-color: color-mix(in srgb, var(--text-2) 45%, var(--bg-dark));
  }

  .full .note {
    display: block;
    margin-top: 0.1rem;
  }
</style>
