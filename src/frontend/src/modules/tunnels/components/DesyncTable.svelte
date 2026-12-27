<script lang="ts">
  import { locale, t } from "../../../data/locale.svelte";
  import { faultOf, strategies, verdictOf } from "../strategies.svelte";

  import { ChevronRight, Delete } from "../../../components/ui/icons";
  import type { DesyncKey } from "../../../types";
  import { sortedRows, type MemorySort } from "../desync";
  import { describeId } from "../strategies";
  import { agoText } from "../tunnel-editor";

  type Props = {
    rows: DesyncKey[];
    now: number;
    sort: MemorySort | undefined;
    whole?: { lost: Set<string>; canFind: boolean; busy: boolean } | undefined;
    onfind?: (row: DesyncKey) => void;
    onforget?: (row: DesyncKey) => void;
  };

  let { rows, now, sort = $bindable(), whole, onfind, onforget }: Props = $props();

  const columns = $derived([
    { key: "key", label: t("Name") },
    { key: "strategy", label: t("Strategy") },
    { key: "wins", label: t("Worked") },
    { key: "losses", label: t("Failed") },
    { key: "at", label: t("Changed") },
  ] as const);
  const sorted = $derived(sortedRows(rows, sort, verdictOf));

  function toggleSort(key: MemorySort["key"]) {
    const turned = sort?.key === key && sort.direction === "asc";
    sort = { key, direction: turned ? "desc" : "asc" };
  }

  function about(row: DesyncKey) {
    const played = row.via !== "fallback" && !row.closed && row.wins > 0 ? row.strategy : "";
    const id = row.pinned ?? played;
    return id && !faultOf(row) ? describeId(id, strategies.rows, t, locale.current) : "";
  }
</script>

<table class:whole>
  <thead>
    <tr>
      {#each columns as column (column.key)}
        <th
          class:num={column.key === "wins" || column.key === "losses"}
          aria-sort={sort?.key === column.key
            ? sort.direction === "asc"
              ? "ascending"
              : "descending"
            : undefined}
        >
          <button type="button" class="sort" onclick={() => toggleSort(column.key)}>
            {column.label}
            {#if sort?.key === column.key}
              <span class="sort-dir" class:desc={sort.direction === "desc"}>
                <ChevronRight size={12} />
              </span>
            {/if}
          </button>
        </th>
      {/each}
      {#if whole}<th aria-label={t("Forget")}></th>{/if}
    </tr>
  </thead>
  <tbody>
    {#each sorted as row (row.proto + row.key)}
      {@const how = about(row)}
      {@const free = row.pinned === undefined}
      {@const away = free && row.via === "fallback" && !row.closed}
      {@const off = free
        ? !away && (row.closed || row.wins === 0)
        : !row.pinned || faultOf(row) !== ""}
      <tr data-desync-row={row.key} data-desync-proto={row.proto}>
        <td class="key"
          >{row.key}{#if row.proto === "quic"}<span class="badge" data-desync-quic>QUIC</span
            >{/if}</td
        >
        <td class:off data-desync-verdict
          >{#if away}<span
              class="badge via"
              class:quiet={!row.learning}
              data-desync-via={row.learning ? "learning" : "none"}>{verdictOf(row)}</span
            >{:else}{verdictOf(row)}{/if}{#if whole?.lost.has(row.proto + row.key)}<button
              type="button"
              class="find"
              aria-haspopup="dialog"
              aria-label="{t('Find')}: {row.key}"
              aria-disabled={!whole.canFind}
              onclick={() => whole.canFind && onfind?.(row)}
              data-desync-find>{t("Find")}</button
            >{/if}{#if how}<span class="how">{how}</span>{/if}</td
        >
        <td class="num" data-label={t("Worked")}>{row.wins}</td>
        <td class="num" data-label={t("Failed")}>{row.losses}</td>
        <td class="ago">{t("{ago} ago").replace("{ago}", () => agoText(now, row.at, t))}</td>
        {#if whole}
          <td class="drop">
            <button
              type="button"
              class="forget"
              title={t("Forget")}
              aria-label={t("Forget {name}").replace(
                "{name}",
                () => row.key + (row.proto === "quic" ? " QUIC" : ""),
              )}
              aria-disabled={whole.busy}
              onclick={() => !whole.busy && onforget?.(row)}
              data-desync-forget><Delete size={16} /></button
            >
          </td>
        {/if}
      </tr>
    {/each}
  </tbody>
</table>

<style>
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.9rem;
  }
  th,
  td {
    padding: 6px 14px;
    text-align: left;
    overflow-wrap: anywhere;
  }
  th:nth-child(n + 3),
  td:nth-child(n + 3) {
    white-space: nowrap;
  }
  th {
    color: var(--text-2);
    font-weight: 600;
    font-size: 0.8rem;
  }
  .whole thead {
    position: sticky;
    top: 0;
    z-index: 1;
    background: var(--bg-dark);
  }
  .sort {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 0;
    border: 0;
    background: none;
    color: inherit;
    font: inherit;
    cursor: pointer;
  }
  .sort:hover,
  .sort-dir {
    color: var(--text);
  }
  .sort-dir {
    display: inline-flex;
    transform: rotate(-90deg);
  }
  .sort-dir.desc {
    transform: rotate(90deg);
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
  .how {
    display: block;
    color: var(--text-2);
    font-size: 0.8rem;
    line-height: 1.3;
    text-wrap: pretty;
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
  .via {
    margin-left: -6px;
    vertical-align: baseline;
    font-size: 0.8rem;
  }
  .via.quiet {
    background: var(--bg-light);
    color: var(--text-2);
  }
  .find {
    margin-left: 8px;
    padding: 1px 9px;
    border: 1px solid var(--bg-light-extra);
    border-radius: 6px;
    background: var(--bg-light-extra);
    color: var(--text);
    font: inherit;
    font-size: 0.8rem;
    cursor: pointer;
  }
  .forget {
    display: inline-flex;
    padding: 4px;
    border: 0;
    border-radius: 6px;
    background: none;
    color: var(--text-2);
    cursor: pointer;
  }
  .forget:hover {
    background: var(--bg-light-extra);
    color: var(--text);
  }
  :is(.find, .forget)[aria-disabled="true"] {
    opacity: 0.5;
    cursor: default;
  }
  td.drop {
    padding: 2px 8px 2px 0;
  }
  @media (min-width: 901px) {
    th:first-child {
      width: 36%;
    }
    .whole th:first-child {
      width: 28%;
    }
    th:nth-child(n + 3) {
      width: 1px;
    }
  }
  @media (max-width: 900px) {
    thead {
      display: block;
    }
    thead tr {
      display: flex;
      flex-wrap: wrap;
      gap: 4px 12px;
      padding: 6px 14px;
    }
    th {
      padding: 0;
    }
    table,
    tbody {
      display: block;
    }
    tbody tr {
      position: relative;
      display: flex;
      flex-wrap: wrap;
      gap: 2px 14px;
      padding: 6px 14px;
    }
    .whole tbody tr {
      content-visibility: auto;
      contain-intrinsic-height: auto 5.5rem;
    }
    td {
      padding: 0;
    }
    td.key,
    td[data-desync-verdict] {
      flex: 1 0 100%;
      min-width: 0;
    }
    .whole td.key {
      box-sizing: border-box;
      padding-right: 36px;
    }
    td.num {
      text-align: left;
    }
    td[data-label]::before {
      content: attr(data-label) ": ";
      color: var(--text-2);
    }
    .ago {
      margin-left: auto;
    }
    td.drop {
      position: absolute;
      top: 2px;
      right: 8px;
      padding: 0;
    }
  }
</style>
