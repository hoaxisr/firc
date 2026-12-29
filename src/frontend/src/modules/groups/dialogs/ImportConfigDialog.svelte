<script lang="ts">
  import { getContext, untrack } from "svelte";

  import Button from "../../../components/ui/Button.svelte";
  import GenericDialog from "../../../components/ui/GenericDialog.svelte";
  import { interfaces } from "../../../data/interfaces.svelte";
  import { locale, t } from "../../../data/locale.svelte";
  import { loadTunnelDevices, tunnelDevices } from "../../../data/tunnel-devices.svelte";
  import ExchangeTree, { type TreeGroup, type TreeItem } from "../components/ExchangeTree.svelte";
  import IfacePicker from "../components/IfacePicker.svelte";
  import { GROUPS_STORE_CONTEXT, LISTS_MAX, type GroupsStore } from "../groups.svelte";

  import type { Group } from "../../../types";
  import {
    groupKey,
    identityOf,
    keptInterface,
    listKeyOf,
    matchesOf,
    mergeExchange,
    needsTarget,
    pick,
    ruleKeyOf,
    strategyKey,
    urlOf,
    worksOtherwise,
    type Exchange,
    type Here,
    type Mode,
    type Picks,
  } from "../exchange";
  import { ruleNote, sizeNote, tickedNote, titleOf, urlText } from "../exchange-rows";
  import {
    addPicked,
    judge,
    pinCheck,
    pinsOf,
    roomFault,
    type Judged,
    type Verdict,
  } from "../exchange-strategies";

  import "./exchange-dialog.css";

  type Props = {
    open: boolean;
    file: Exchange;
    fileName: string;
    onclose: () => void;
    onimport: (groups: number, strategies: number) => void;
  };

  let { open, file, fileName, onclose, onimport }: Props = $props();

  const store = getContext<GroupsStore>(GROUPS_STORE_CONTEXT);

  let mine = $state.raw<Group[]>([]);
  let picks = $state.raw<Picks>(new Set());
  let modes = $state.raw<ReadonlyMap<string, Mode>>(new Map());
  let target = $state<string | string[]>("");
  let judged = $state.raw<Judged | null>(null);
  let judging = $state<"busy" | "failed" | "">("");
  let landing = $state(false);
  let why = $state("");
  let turn = 0;

  const here = $derived<Here>({
    interfaces: new Set(interfaces.list.map((i) => i.id)),
    tunnels: new Set(tunnelDevices.list.map((d) => d.id)),
    desync: new Set(tunnelDevices.list.filter((d) => d.desync).map((d) => d.device)),
  });
  const pinned = $derived(file.groups.some((g) => g.rules.some((rule) => rule.strategy)));

  type Rows = { at: number; group: TreeGroup };

  const rowsOf = (byId: ReadonlyMap<string, Mode>): Rows[] => {
    const owners = new Map(mine.flatMap((g) => g.lists.map((l) => [urlOf(l), g] as const)));
    const matches = matchesOf(mine, file.groups);
    return file.groups.map((source, g) => {
      const at = matches[g];
      const match = mine[at];
      const add = match !== undefined && byId.get(match.id) !== "replace";
      const known = new Set(add ? match.rules.map(identityOf) : []);
      const rules = source.rules.map((rule, r): TreeItem => {
        const off = known.has(identityOf(rule));
        return {
          key: ruleKeyOf(g, r),
          text: rule.rule,
          note: off ? t("already there") : ruleNote(rule, t),
          off,
        };
      });
      const lists = source.lists.map((list, l): TreeItem => {
        const owner = owners.get(urlOf(list));
        const off = owner !== undefined && (owner !== match || add);
        return {
          key: listKeyOf(g, l),
          text: urlText(list.url),
          note: !off
            ? t("list")
            : owner === match
              ? t("already there")
              : t("already in the group {name}").replace("{name}", () => titleOf(owner, t)),
          off,
        };
      });
      const size = { rules: source.rules.length, lists: source.lists.length };
      const fresh = [...rules, ...lists].filter((item) => !item.off).length;
      return {
        at,
        group: {
          key: groupKey(g),
          name: titleOf(source, t),
          note: !match
            ? `${worksOtherwise(mine, source) ? t("new: your group of this name works differently") : t("new here")} · ${sizeNote(size, t, locale.current)}`
            : !add
              ? t("its rules and lists will be replaced")
              : fresh > 0
                ? t("you have it, new here: {n}").replace("{n}", String(fresh))
                : t("you have it, nothing new"),
          tone: match ? undefined : "new",
          off: add && fresh === 0,
          items: [...rules, ...lists],
        },
      };
    });
  };

  const rows = $derived(rowsOf(modes));

  const pickable = ({ group }: Rows) =>
    group.off ? [] : [group.key, ...group.items.filter((i) => !i.off).map((i) => i.key)];

  const newOnes = (all: Judged) =>
    file.strategies.map((s) => s.name).filter((name) => all.rows.get(name)?.kind === "new");

  async function judgeAll(first: boolean) {
    const own = ++turn;
    if (file.strategies.length === 0 && !pinned) return;
    judging = "busy";
    try {
      const [answer] = await Promise.all([judge(file, t), loadTunnelDevices()]);
      if (own !== turn) return;
      judged = answer;
      const fresh = newOnes(answer);
      const gone = chosen.filter((name) => !fresh.includes(name));
      picks = pick(picks, gone.map(strategyKey), false);
      if (first) picks = pick(picks, fresh.map(strategyKey), true);
      judging = "";
    } catch {
      if (own !== turn) return;
      judged = null;
      judging = "failed";
    }
  }

  $effect(() => {
    if (!open) return;
    untrack(() => {
      refresh();
      modes = new Map();
      picks = new Set(rowsOf(new Map()).flatMap(pickable));
      target = "";
      judged = null;
      judging = "";
      landing = false;
      why = "";
      void loadTunnelDevices();
      void judgeAll(true);
    });
    return () => void turn++;
  });

  const chosen = $derived(
    file.strategies.map((s) => s.name).filter((name) => picks.has(strategyKey(name))),
  );

  const verdictNote = (row: Verdict | undefined) => {
    switch (row?.kind) {
      case "new": {
        const parts = [
          row.proto === "quic" && "QUIC",
          t("new here"),
          row.upload.length > 0 &&
            t("together with {files}").replace("{files}", () => row.upload.join(", ")),
        ].filter(Boolean);
        return parts.join(" · ");
      }
      case "same":
        return t("already there");
      case "twin":
        return t("the same as {name}").replace("{name}", () => row.of);
      case "no":
        return row.why;
      default:
        return judging === "busy" ? t("checking") : "";
    }
  };

  const strategyRows = $derived(
    file.strategies.map((strategy): TreeItem => {
      const row = judged?.rows.get(strategy.name);
      const renamed = row?.kind === "new" && row.as !== strategy.name;
      return {
        key: strategyKey(strategy.name),
        text: strategy.name,
        note: renamed
          ? t("you have another one of this name, it is added as {name}").replace(
              "{name}",
              () => row.as,
            )
          : verdictNote(row),
        tone: renamed || row?.kind === "no" ? "warn" : row?.kind === "new" ? "new" : undefined,
        off: row?.kind !== "new",
      };
    }),
  );

  const how = (goal: string | string[]) => ({
    picks,
    modes,
    target: goal,
    pins: judged ? pinsOf(judged, chosen) : new Map<string, string>(),
    canPin: judged ? pinCheck(judged) : () => false,
    here,
  });

  const asksTarget = $derived(needsTarget(mine, file, picks, here));
  const preview = $derived(open ? mergeExchange(mine, file, how(target)) : null);
  const crowded = $derived(
    preview?.groups.find(
      (group) =>
        group.lists.length > LISTS_MAX &&
        (preview.fresh.includes(group.id) || preview.touched.includes(group.id)),
    ),
  );
  const fault = $derived(
    !store.canAdd
      ? t("Failed to load groups")
      : crowded
        ? t("The group {name} would hold more than 16 lists").replace("{name}", () =>
            titleOf(crowded, t),
          )
        : judged
          ? roomFault(judged, chosen, t)
          : "",
  );
  const bare = $derived(asksTarget && target === "" ? 0 : (preview?.unpinned ?? 0));
  const unfit = $derived(fault !== "" || (asksTarget && target === ""));
  const blocked = $derived(landing || judging === "busy" || picks.size === 0 || unfit);

  const settingsNote = (g: number) => {
    const source = file.groups[g];
    const match = mine[rows[g].at];
    if (!source.full || (match && modes.get(match.id) !== "replace")) return "";
    const { devices, resolve, check } = source;
    const tells = devices.allow.length + devices.deny.length > 0 || resolve.server || check;
    if (!match && !tells) return "";
    return keptInterface(source, here) === ""
      ? t("The interfaces of the group are not here, its devices and DNS are not taken")
      : t("The interface, devices and DNS of the group come from the file too");
  };

  function setMode(id: string, mode: Mode) {
    if ((modes.get(id) ?? "add") === mode) return;
    const keys = () => rows.filter(({ at }) => mine[at]?.id === id).flatMap(pickable);
    const before = keys();
    const left = new Set(before.filter((key) => !picks.has(key)));
    modes = new Map(modes).set(id, mode);
    picks = pick(
      pick(picks, before, false),
      keys().filter((key) => !left.has(key)),
      true,
    );
  }

  const refresh = () => (mine = $state.snapshot(store.data) as Group[]);

  async function submit() {
    refresh();
    if (blocked) return;
    landing = true;
    why = "";
    if (judged && chosen.length > 0) {
      why = await addPicked(file, judged, chosen);
      if (why) {
        landing = false;
        await judgeAll(false);
        return;
      }
    }
    refresh();
    if (unfit) {
      landing = false;
      await judgeAll(false);
      return;
    }
    const merged = mergeExchange(mine, file, how(target));
    store.applyExchange(merged);
    landing = false;
    onimport(merged.fresh.length + merged.touched.length, chosen.length);
    onclose();
  }

  const close = () => {
    if (!landing) onclose();
  };
</script>

<GenericDialog
  {open}
  title={t("Import from a file")}
  maxWidth={640}
  contentClass="exchange"
  on:close={close}
  on:submit={submit}
>
  <span slot="title" class="file">{fileName}</span>
  <div slot="body" class="parts">
    {#if asksTarget}
      <div class="target">
        <span>{t("Send new groups to")}</span>
        <IfacePicker
          bind:value={target}
          closed="chain"
          class="interface-select"
          placeholder={t("Choose an interface")}
        />
      </div>
    {/if}
    <ExchangeTree
      groups={rows.map(({ group }, g) => ({ ...group, hint: settingsNote(g) }))}
      strategies={strategyRows}
      {picks}
      onpick={(keys, on) => (picks = pick(picks, keys, on))}
      about={chosen.length > 0
        ? t("The strategies are saved at once, the groups after «Save»")
        : ""}
    >
      {#snippet extra(g)}
        {@const match = mine[rows[g].at]}
        {#if match}
          {@const mode = modes.get(match.id) ?? "add"}
          <div
            class="modes"
            role="group"
            aria-label={t("What to do with the group {name}").replace("{name}", () =>
              titleOf(match, t),
            )}
          >
            {#each [["add", t("Add to mine")], ["replace", t("Replace mine")]] as const as [value, label] (value)}
              <button
                type="button"
                aria-pressed={mode === value}
                onclick={() => setMode(match.id, value)}>{label}</button
              >
            {/each}
          </div>
        {/if}
      {/snippet}
    </ExchangeTree>
    {#if judging === "busy"}
      <p class="note" role="status">{t("Reading the strategies…")}</p>
    {:else if judging === "failed"}
      <p class="note warn" role="alert">
        {t("The strategies of the router could not be read. The groups can go without them")}
        <button type="button" class="link" onclick={() => judgeAll(true)}>{t("Try again")}</button>
      </p>
    {/if}
    {#if file.oldLists.count > 0}
      <div class="note warn" role="status">
        {t(
          "These lists are not imported: this file keeps one list under the old key, and lists are now added to a group by hand",
        )}
        <ul>
          {#each file.oldLists.urls as url, i (i)}<li>{url}</li>{/each}
        </ul>
        {#if file.oldLists.count > file.oldLists.urls.length}
          {t("and {n} more").replace(
            "{n}",
            String(file.oldLists.count - file.oldLists.urls.length),
          )}
        {/if}
      </div>
    {/if}
  </div>
  <div slot="actions" class="foot">
    <div class="sum">
      <span role="status">{tickedNote(picks, t, locale.current)}</span>
      {#if fault || why}
        <span class="bad" role="alert">{fault || why}</span>
      {:else if asksTarget && target === ""}
        <span class="warn" role="status">{t("Choose where the new groups go")}</span>
      {:else if bare > 0 && judging !== "busy"}
        <span class="warn" role="status">
          {t("Rules that lose their strategy: {n}").replace("{n}", String(bare))}
        </span>
      {/if}
    </div>
    <Button type="button" onclick={close} disabled={landing}>{t("Cancel")}</Button>
    <Button type="submit" class="primary" disabled={blocked}>{t("Import")}</Button>
  </div>
</GenericDialog>

<style>
  .file {
    margin-left: 0.6rem;
    color: var(--text-2);
    font-size: 0.9rem;
    font-weight: 400;
    overflow-wrap: anywhere;
  }

  .note {
    margin: 0;
    color: var(--text-2);
    font-size: 0.85rem;
  }

  .warn {
    color: var(--yellow-bright);
  }

  .bad {
    color: var(--danger);
  }

  ul {
    margin: 0.25rem 0;
    padding-left: 1.1rem;
    word-break: break-all;
  }

  .link {
    padding: 0;
    border: 0;
    background: none;
    color: var(--accent);
    font: inherit;
    cursor: pointer;
  }

  .target {
    display: flex;
    flex-direction: column;
    gap: 0.4rem;
    color: var(--text-2);
    font-size: 0.9rem;
  }

  .modes {
    display: flex;
    flex: none;
    padding: 2px;
    border: 1px solid var(--bg-light-extra);
    border-radius: 0.5rem;
  }

  .modes button {
    flex: 1;
    padding: 0.25rem 0.7rem;
    border: 0;
    border-radius: 0.35rem;
    background: none;
    color: var(--text-2);
    font: inherit;
    font-size: 0.85rem;
    white-space: nowrap;
    cursor: pointer;
  }

  .modes button[aria-pressed="true"] {
    background: var(--bg-light-extra);
    color: var(--text);
  }

  @media (max-width: 600px) {
    .modes {
      order: 1;
      flex-basis: calc(100% - 20px - 0.75rem);
      box-sizing: border-box;
      margin-left: auto;
    }
  }
</style>
