<script lang="ts">
  import { untrack } from "svelte";

  import SearchClear from "../../components/ui/SearchClear.svelte";
  import Select from "../../components/ui/Select.svelte";
  import { groupsBridge } from "../../data/groups-bridge.svelte";
  import { hosts } from "../../data/hosts.svelte";
  import { interfaces } from "../../data/interfaces.svelte";
  import { locale, t } from "../../data/locale.svelte";
  import { persistedState } from "../../utils/persisted-state.svelte";
  import ConnDiagram from "./ConnDiagram.svelte";

  import { GroupExpand, Search } from "../../components/ui/icons";
  import { ifaceTitle } from "../../data/iface-choices";
  import { fetcher, HttpError } from "../../utils/fetcher";
  import { counted } from "../../utils/plural";
  import { formatSize } from "../tunnels/sub-usage";
  import { formatRate } from "../tunnels/tunnel-editor";
  import {
    collect,
    failureText,
    fold,
    isPast,
    keepOrder,
    matchesConn,
    measure,
    oncePerId,
    pauseTraffic,
    picked,
    ruleQuery,
    ruleView,
    sortFolds,
    sortRows,
    toRows,
    type ConnsRes,
    type Fold,
    type FoldBy,
    type Measured,
    type Pick,
    type Rate,
    type Row,
    type RuleAnswer,
    type SortBy,
    type Traffic,
  } from "./connections";
  import { deviceNames, namedHosts } from "./journal";

  let { active = false, narrow = false }: { active?: boolean; narrow?: boolean } = $props();

  const MIN_WAIT_MS = 2000;
  const RETRY_MS = 5000;
  const DEADLINE_MS = 15_000;
  const RULE_RETRY_MS = 1000;

  type RuleState =
    | { state: "asking" }
    | { state: "found"; rule: string; type: string; list: string | null }
    | { state: "gone" }
    | { state: "failed" };

  const diagramOn = persistedState("connections_diagram", true);
  let scope = $state<"firc" | "all">("firc");
  let view = $state<"list" | FoldBy>("list");
  let sortBy = $state<SortBy>("speed");
  let query = $state("");
  let pick = $state<(Pick & { label: string }) | null>(null);
  let data = $state.raw<ConnsRes | null>(null);
  let speed = $state.raw(new Map<string, Rate>());
  let traffic = $state.raw<Traffic | null>(null);
  let failure = $state<string | null>(null);
  let visible = $state(typeof document === "undefined" || document.visibilityState === "visible");
  let openRow = $state<string | null>(null);
  let openFolds = $state(new Set<string>());
  let pointerIn = $state(false);
  let focusIn = $state(false);
  let rule = $state<({ key: string } & RuleState) | null>(null);
  let ruleAsk = 0;
  let measured: Measured | null = null;
  let lastTop: string[] = [];
  let lastInner = new Map<string, string[]>();
  let lastShape = "";

  const live = $derived(active && visible);
  const names = $derived(deviceNames(namedHosts(hosts.list, hosts.peers)));
  const macs = $derived(
    new Map(hosts.list.filter((h) => h.mac && h.name).map((h) => [h.mac.toLowerCase(), h.name])),
  );
  const ifaces = $derived(new Map(interfaces.list.map((i) => [i.id, ifaceTitle(i).title])));
  const rows = $derived(data ? toRows(data.connections, speed, names, macs, t, ifaces) : []);
  const hold = $derived(
    pointerIn ||
      focusIn ||
      (view !== "list" && openFolds.size > 0) ||
      (openRow !== null && rows.some((r) => r.key === openRow)),
  );
  const searched = $derived(rows.filter((r) => matchesConn(r, query)));
  const shown = $derived(pick ? searched.filter((r) => picked(r, pick!)) : searched);
  const total = $derived(data ? (scope === "firc" ? data.firc : data.firc + data.past) : 0);
  const withDiagram = $derived(!narrow && diagramOn.current && !failure);
  const flows = $derived(
    withDiagram && traffic
      ? toRows(traffic.conns, traffic.sums, names, macs, t, ifaces).filter((r) =>
          matchesConn(r, query),
        )
      : [],
  );

  const shape = $derived(JSON.stringify([view, sortBy, scope, query, pick?.label ?? ""]));

  const ordered = $derived.by(() => {
    const keep = hold && shape === lastShape;
    lastShape = shape;
    if (view === "list") {
      const sorted = sortRows(shown, sortBy);
      const out = keep ? keepOrder(lastTop, sorted, (r) => r.key) : sorted;
      lastTop = out.map((r) => r.key);
      return { rows: out, folds: [] };
    }
    const sorted = sortFolds(fold(shown, view), sortBy);
    const out = keep ? keepOrder(lastTop, sorted, (f) => f.key) : sorted;
    lastTop = out.map((f) => f.key);
    const inner = new Map<string, string[]>();
    const folds = out.map((f) => {
      const kids = sortRows(f.rows, sortBy);
      const kept = keep ? keepOrder(lastInner.get(f.key) ?? [], kids, (r) => r.key) : kids;
      inner.set(
        f.key,
        kept.map((r) => r.key),
      );
      return { ...f, rows: kept };
    });
    lastInner = inner;
    return { rows: [], folds };
  });

  const sums = $derived(
    shown.reduce<Rate>(
      (s, r) => ({
        down: r.rate.down === null ? s.down : (s.down ?? 0) + r.rate.down,
        up: r.rate.up === null ? s.up : (s.up ?? 0) + r.rate.up,
      }),
      { down: null, up: null },
    ),
  );

  const scopeOptions = $derived([
    { value: "firc", label: t("Only in groups") },
    { value: "all", label: t("All connections") },
  ]);
  const viewOptions = $derived([
    { value: "list", label: t("As a list") },
    { value: "device", label: t("By device") },
    { value: "group", label: t("By group") },
    { value: "domain", label: t("By domain") },
  ]);
  const sortOptions = $derived([
    { value: "speed", label: t("By speed") },
    { value: "bytes", label: t("By bytes") },
  ]);

  function codeOf(e: unknown): string {
    if (e instanceof HttpError) {
      try {
        const code = JSON.parse(e.message)?.code;
        if (typeof code === "string") return code;
      } catch {}
      return `http-${e.status}`;
    }
    return "unreachable";
  }

  $effect(() => {
    const onVisibility = () => (visible = document.visibilityState === "visible");
    document.addEventListener("visibilitychange", onVisibility);
    return () => document.removeEventListener("visibilitychange", onVisibility);
  });

  $effect(() => {
    if (openRow !== null && data && !rows.some((r) => r.key === openRow)) {
      openRow = null;
      rule = null;
    }
  });

  $effect(() => {
    const wanted = scope;
    untrack(() => (traffic = pauseTraffic(traffic)));
    if (!live) return;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let request: AbortController | undefined;
    async function tick() {
      let wait = RETRY_MS;
      request = new AbortController();
      const asked = request;
      const deadline = setTimeout(() => asked.abort(), DEADLINE_MS);
      try {
        const res = await fetcher.get<ConnsRes>(`/system/connections?scope=${wanted}`, {
          quiet: true,
          signal: asked.signal,
        });
        if (stopped) return;
        const conns = oncePerId(res.connections ?? []);
        const all = wanted === "firc" ? res.firc : res.firc + res.past;
        measured = measure(measured, { at: res.at, connections: conns });
        speed = measured.speed;
        traffic = collect(
          traffic,
          { at: res.at, connections: conns },
          !res.partial && res.shown >= all,
        );
        data = { ...res, connections: conns };
        failure = null;
        wait = Math.max(MIN_WAIT_MS, 10 * (res.tookMs ?? 0));
      } catch (e) {
        if (stopped) return;
        failure = codeOf(e);
        measured = null;
        traffic = pauseTraffic(traffic);
        speed = new Map();
      } finally {
        clearTimeout(deadline);
      }
      timer = setTimeout(() => void tick(), wait);
    }
    untrack(() => void tick());
    return () => {
      stopped = true;
      request?.abort();
      if (timer) clearTimeout(timer);
      measured = null;
    };
  });

  function setScope(v: string) {
    const next = v === "all" ? "all" : "firc";
    if (next === scope) return;
    scope = next;
    data = null;
    pick = null;
    measured = null;
    traffic = null;
    speed = new Map();
  }

  function listsOf(groupId: string) {
    return groupsBridge.store?.data.find((g) => g.id === groupId)?.lists ?? [];
  }

  const pause = (ms: number) => new Promise((done) => setTimeout(done, ms));

  async function askRule(r: Row) {
    const query = ruleQuery(r.c);
    rule = null;
    if (!query) return;
    const key = r.key;
    const groupId = r.c.group!.id;
    const ask = ++ruleAsk;
    const put = (v: RuleState) => {
      if (ask === ruleAsk && openRow === key) rule = { key, ...v };
    };
    put({ state: "asking" });
    for (let attempt = 0; ; attempt++) {
      try {
        const answer = await fetcher.get<RuleAnswer>(query, { quiet: true });
        put({ state: "found", ...ruleView(answer, listsOf(groupId)) });
        return;
      } catch (e) {
        const status = e instanceof HttpError ? e.status : 0;
        if (status === 429 && attempt === 0) {
          await pause(RULE_RETRY_MS);
          if (ask !== ruleAsk) return;
          continue;
        }
        put(status === 404 ? { state: "gone" } : { state: "failed" });
        return;
      }
    }
  }

  function toggleRow(r: Row) {
    if (openRow === r.key) {
      openRow = null;
      rule = null;
      ruleAsk++;
      return;
    }
    openRow = r.key;
    void askRule(r);
  }

  function toggleFold(key: string) {
    const next = new Set(openFolds);
    if (next.has(key)) next.delete(key);
    else next.add(key);
    openFolds = next;
  }

  function showAll() {
    query = "";
    pick = null;
  }

  const rateText = (v: number | null) => (v === null ? "—" : formatRate(v, t));
  const sizeText = (v: number | null | undefined) =>
    v === null || v === undefined ? "—" : formatSize(v, t);
  const countText = (n: number) =>
    counted(
      n,
      locale.current,
      t("{n} connection"),
      t("{n} connections (2-4)"),
      t("{n} connections"),
    );

  function wayTitle(r: Row): string {
    const id = r.c.tunnel?.id ?? (r.c.group && r.c.interface);
    return id && id !== r.way ? `${r.way} · ${id}` : r.way;
  }

  function pathText(r: Row): string {
    if (isPast(r.c)) return `${r.group} → ${r.way}`;
    if (!r.c.group) return r.way;
    const id = r.c.interface ?? "";
    const parts = [r.group, r.iface === id ? id : `${r.iface} (${id})`];
    if (r.c.tunnel && r.way !== r.iface) parts.push(r.way);
    return parts.filter(Boolean).join(" → ");
  }

  const addr = (a: string, port: number) => (a.includes(":") ? `[${a}]:${port}` : `${a}:${port}`);
</script>

{#snippet speedCell(down: number | null, up: number | null)}
  <span class="num sp"
    ><span class="dn">↓ {rateText(down)}</span><span class="up">↑ {rateText(up)}</span></span
  >
{/snippet}

{#snippet bytesCell(down: number | null | undefined, up: number | null | undefined)}
  <span class="num by"
    ><span class="dn">↓ {sizeText(down)}</span><span class="up">↑ {sizeText(up)}</span></span
  >
{/snippet}

{#snippet connRow(r: Row, kid: boolean)}
  {@const open = openRow === r.key}
  <div class="item" role="listitem" class:kid class:open>
    <button type="button" class="crow" aria-expanded={open} onclick={() => toggleRow(r)}>
      <span class="dom" title={r.domain}>{r.domain || "—"}</span>
      <span class="dev" title={r.device === r.c.client ? r.device : `${r.device} · ${r.c.client}`}
        >{r.device}</span
      >
      <span class="grp" class:past={!r.c.group} title={r.group}>{r.group}</span>
      <span class="way" class:past={!r.c.group} title={wayTitle(r)}>{r.way}</span>
      <span class="gw" class:past={!r.c.group}>{r.c.group ? `${r.group} · ${r.way}` : r.way}</span>
      <span class="proto">{r.c.proto.toUpperCase()}</span>
      {@render speedCell(r.rate.down, r.rate.up)}
      {@render bytesCell(r.c.down, r.c.up)}
      <span class="chev" aria-hidden="true"><GroupExpand size={16} /></span>
    </button>
    {#if open}
      <dl class="details">
        {#if r.c.name}
          <dt>{t("Domain")}</dt>
          <dd>
            <span class="name">{r.c.name}</span>{#if isPast(r.c)}<span class="soft"
                >{t("probably")}</span
              >{/if}
          </dd>
        {/if}
        <dt>{t("Device")}</dt>
        <dd>
          <span class="mono">{addr(r.c.client, r.c.port)}</span>{#if r.c.mac}<span class="mono soft"
              >{r.c.mac}</span
            >{/if}
        </dd>
        {#if r.c.fake}
          <dt>{t("Substitute address")}</dt>
          <dd class="mono">{r.c.fake}</dd>
        {/if}
        <dt>{t("Real address")}</dt>
        <dd class="mono">
          {#if r.c.real}{addr(r.c.real, r.c.dstPort)}{:else}<span class="soft"
              >{t("not known yet")}</span
            >{/if}
        </dd>
        <dt>{t("Path")}</dt>
        <dd>{pathText(r)}</dd>
        {#if rule && rule.key === r.key}
          <dt>{t("Rule")}</dt>
          <dd class="rule">
            {#if rule.state === "found"}
              {@const list = rule.list}
              <span class="mono">{rule.rule}</span><span class="soft">{rule.type}</span
              >{#if list}<span class="soft">{t("list {name}").replace("{name}", () => list)}</span
                >{/if}
            {:else if rule.state === "asking"}
              <span class="soft">{t("looking…")}</span>
            {:else if rule.state === "gone"}
              <span class="soft">{t("the rule has changed since")}</span>
            {:else}
              <span class="soft">{t("could not find out")}</span>
            {/if}
          </dd>
        {/if}
      </dl>
    {/if}
  </div>
{/snippet}

{#snippet foldRow(f: Fold)}
  {@const open = openFolds.has(f.key)}
  <div class="item fold" role="listitem" class:open>
    <button type="button" class="crow" aria-expanded={open} onclick={() => toggleFold(f.key)}>
      <span class="dom" title={f.label}
        ><span class="fchev" aria-hidden="true"><GroupExpand size={16} /></span>{f.label}</span
      >
      <span class="cnt">{countText(f.rows.length)}</span>
      {@render speedCell(f.rateDown, f.rateUp)}
      {@render bytesCell(f.down, f.up)}
    </button>
  </div>
  {#if open}
    {#each f.rows as r (r.key)}
      {@render connRow(r, true)}
    {/each}
  {/if}
{/snippet}

<div class="ct-bar">
  <label class="field search">
    <Search size={18} aria-hidden="true" />
    <input
      type="search"
      bind:value={query}
      placeholder={t("domain, device, address, group or node")}
      aria-label={t("domain, device, address, group or node")}
    />
    <SearchClear bind:value={query} />
  </label>
  <div class="seg" role="group" aria-label={t("Which connections")}>
    {#each scopeOptions as o (o.value)}
      <button type="button" aria-pressed={scope === o.value} onclick={() => setScope(o.value)}
        >{o.label}</button
      >
    {/each}
  </div>
  <div class="field sel">
    <Select
      options={viewOptions}
      selected={view}
      onValueChange={(v) => (view = v as typeof view)}
      ariaLabel={t("View")}
    />
  </div>
  <div class="field sel">
    <Select
      options={sortOptions}
      selected={sortBy}
      onValueChange={(v) => (sortBy = v as SortBy)}
      ariaLabel={t("Sort")}
    />
  </div>
  {#if !narrow}
    <button
      type="button"
      class="tog"
      aria-pressed={diagramOn.current}
      onclick={() => (diagramOn.current = !diagramOn.current)}>{t("Diagram")}</button
    >
  {/if}
</div>

{#if failure}
  <p class="status err" role="alert">
    {failureText(failure, t)}
    {#if data}<span class="soft">{t("The rows are from the last good answer.")}</span>{/if}
    <span class="soft">{t("Trying again in a few seconds.")}</span>
  </p>
{/if}

{#if data || !failure}
  <div
    class="card"
    role="region"
    aria-label={t("Connections")}
    onpointerenter={() => (pointerIn = true)}
    onpointerleave={() => (pointerIn = false)}
    onfocusin={() => (focusIn = true)}
    onfocusout={(e) => {
      if (!e.currentTarget.contains(e.relatedTarget as Node | null)) focusIn = false;
    }}
  >
    {#if data}
      <div class="sum">
        <span>{t("in groups: {n}").replace("{n}", () => String(data!.firc))}</span>
        <span>{t("no group: {n}").replace("{n}", () => String(data!.past))}</span>
        {#if data.partial}
          <span class="cut">{t("Not everything is shown: there are too many connections")}</span>
        {/if}
        {#if data.shown < total}
          <span class="cut"
            >{t("shown {shown} of {total}, with the most traffic")
              .replace("{shown}", () => String(data!.shown))
              .replace("{total}", () => String(total))}</span
          >
        {/if}
        <span class="total"
          >{t("now")} ↓ <b>{rateText(sums.down)}</b> ↑ <b>{rateText(sums.up)}</b></span
        >
      </div>
    {/if}
    {#if withDiagram && data && (data.connections.length > 0 || flows.length > 0)}
      <ConnDiagram rows={flows} seconds={traffic?.seconds ?? 0} {pick} onpick={(p) => (pick = p)} />
    {/if}
    {#if pick}
      <div class="picked">
        <span>{t("Only: {what}").replace("{what}", () => pick!.label)}</span>
        <button type="button" class="link" onclick={() => (pick = null)}>{t("Show all")}</button>
      </div>
    {/if}
    {#if !data}
      <p class="empty">{t("Reading the connections…")}</p>
    {:else if data.connections.length === 0}
      <p class="empty">
        {scope === "firc"
          ? t("Nothing goes through the groups now.")
          : t("No connections are open now.")}
      </p>
    {:else if shown.length === 0}
      <p class="empty">
        {pick && searched.length > 0
          ? t("These connections are closed already.")
          : t("Nothing matches the search.")}
        <button type="button" class="link" onclick={showAll}>{t("Show all")}</button>
      </p>
    {:else}
      <div class="head" aria-hidden="true">
        <span>{view === "list" ? t("Domain") : ""}</span>
        <span>{view === "list" ? t("Device") : ""}</span>
        <span>{view === "list" ? t("Group") : ""}</span>
        <span>{view === "list" ? t("Way out") : ""}</span>
        <span>{view === "list" ? t("Protocol") : ""}</span>
        <span class="num">{t("Speed")}</span>
        <span class="num">{t("Bytes")}</span>
        <span></span>
      </div>
      <div class="body" role="list" class:folds={view !== "list"}>
        {#if view === "list"}
          {#each ordered.rows as r (r.key)}
            {@render connRow(r, false)}
          {/each}
        {:else}
          {#each ordered.folds as f (f.key)}
            {@render foldRow(f)}
          {/each}
        {/if}
      </div>
    {/if}
  </div>
{/if}

<style>
  .ct-bar {
    display: flex;
    flex-wrap: wrap;
    gap: 0.5rem;
    align-items: center;
    margin-bottom: 0.5rem;
  }
  .field {
    display: inline-flex;
    align-items: center;
    gap: 0.4rem;
    height: 2.75rem;
    box-sizing: border-box;
    padding: 0 0.6rem;
    background: var(--bg-light);
    border: 1px solid var(--bg-light-extra);
    border-radius: 0.5rem;
    color: var(--text-2);
  }
  .field.search {
    flex: 1 1 14rem;
    min-width: 0;
    max-width: 26rem;
    cursor: text;
  }
  .field.search input {
    all: unset;
    flex: 1;
    min-width: 0;
    text-overflow: ellipsis;
    color: var(--text);
    font-size: 0.92rem;
  }
  .field.sel {
    padding: 0 0.3rem;
  }
  .seg {
    display: inline-flex;
    height: 2.75rem;
    box-sizing: border-box;
    padding: 0.2rem;
    gap: 0.2rem;
    background: var(--bg-light);
    border: 1px solid var(--bg-light-extra);
    border-radius: 0.5rem;
  }
  .seg button,
  .tog {
    all: unset;
    cursor: pointer;
    padding: 0 0.7rem;
    border-radius: 0.35rem;
    color: var(--text-2);
    font-size: 0.92rem;
    white-space: nowrap;
    line-height: 2.2rem;
  }
  .seg button[aria-pressed="true"] {
    background: var(--bg-light-extra);
    color: var(--text);
  }
  .tog {
    margin-left: auto;
    line-height: 2.75rem;
    height: 2.75rem;
    box-sizing: border-box;
    border: 1px solid var(--bg-light-extra);
    border-radius: 0.5rem;
    background: var(--bg-light);
  }
  .tog[aria-pressed="true"] {
    color: var(--text);
    box-shadow: inset 0 -2px 0 var(--accent);
  }
  .seg button:hover,
  .tog:hover {
    color: var(--text);
  }
  .seg button:focus-visible,
  .tog:focus-visible,
  .crow:focus-visible,
  .link:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }
  .status {
    margin: 0 0 0.5rem;
    font-size: 0.88rem;
  }
  .status.err {
    color: var(--red);
  }
  .soft {
    color: var(--text-2);
  }
  .card {
    container-type: inline-size;
    background: var(--bg-light);
    border: 1px solid var(--bg-light-extra);
    border-radius: 0.6rem;
    overflow: hidden;
  }
  .sum {
    display: flex;
    flex-wrap: wrap;
    gap: 0.3rem 1.1rem;
    padding: 0.55rem 0.9rem;
    border-bottom: 1px solid var(--bg-light-extra);
    color: var(--text-2);
    font-size: 0.85rem;
  }
  .sum .cut {
    color: var(--orange);
  }
  .sum .total {
    margin-left: auto;
    white-space: nowrap;
    font-variant-numeric: tabular-nums;
  }
  .sum b {
    color: var(--text);
    font-weight: 600;
  }
  .picked {
    display: flex;
    gap: 1rem;
    align-items: baseline;
    padding: 0.5rem 0.9rem;
    border-bottom: 1px solid var(--bg-light-extra);
    background: color-mix(in srgb, var(--accent) 8%, transparent);
    font-size: 0.88rem;
  }
  .link {
    all: unset;
    cursor: pointer;
    color: var(--accent);
  }
  .empty {
    margin: 1rem;
    color: var(--text-2);
  }
  .empty .link {
    margin-left: 0.5rem;
  }
  .crow {
    all: unset;
    width: 100%;
    box-sizing: border-box;
    cursor: pointer;
    font-size: 0.88rem;
  }
  .head,
  .crow {
    display: grid;
    grid-template-columns:
      minmax(0, 1.7fr) minmax(0, 1fr) minmax(0, 0.9fr) minmax(0, 1fr) 3rem
      7.6rem 6.6rem 1rem;
    gap: 0.7rem;
    align-items: center;
    padding: 0.45rem 0.9rem;
  }
  .head {
    border-bottom: 1px solid var(--bg-light-extra);
    color: var(--text-2);
    font-size: 0.74rem;
    letter-spacing: 0.03em;
  }
  .item {
    border-bottom: 1px solid color-mix(in srgb, var(--bg-light-extra) 60%, transparent);
    content-visibility: auto;
    contain-intrinsic-size: auto 2.9rem;
  }
  .crow:hover {
    background: var(--bg-dark);
  }
  .crow > span {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .dom {
    font-weight: 600;
  }
  .kid .dom {
    padding-left: 1.4rem;
    font-weight: 500;
  }
  .dev,
  .grp,
  .way {
    color: var(--text);
  }
  .past {
    color: var(--text-2);
  }
  .gw {
    display: none;
  }
  .proto {
    color: var(--text-2);
    font-size: 0.74rem;
    font-family: var(--font-mono);
  }
  .num {
    text-align: right;
    font-variant-numeric: tabular-nums;
  }
  .sp,
  .by {
    display: flex;
    flex-direction: column;
    align-items: flex-end;
    font-size: 0.8rem;
  }
  .sp .up,
  .by .up {
    color: var(--text-2);
    font-size: 0.74rem;
  }
  .chev,
  .fchev {
    display: inline-flex;
    color: var(--text-2);
    transition: transform 0.15s;
  }
  .chev {
    transform: rotate(-90deg);
  }
  .open > .crow .chev {
    transform: none;
  }
  .fchev {
    margin-right: 0.4rem;
    vertical-align: -3px;
    transform: rotate(-90deg);
  }
  .fold.open .fchev {
    transform: none;
  }
  .fold {
    background: color-mix(in srgb, var(--bg-dark) 45%, transparent);
  }
  .fold .crow .dom {
    grid-column: 1 / 4;
  }
  .fold .cnt {
    grid-column: 4 / 6;
    color: var(--text-2);
    font-size: 0.82rem;
  }
  .fold .sp {
    grid-column: 6;
  }
  .details {
    display: grid;
    grid-template-columns: max-content minmax(0, 1fr);
    gap: 0.3rem 1rem;
    margin: 0;
    padding: 0.2rem 0.9rem 0.7rem 2.3rem;
    font-size: 0.85rem;
  }
  .details dt {
    color: var(--text-2);
  }
  .details dd {
    margin: 0;
    display: flex;
    flex-wrap: wrap;
    gap: 0.2rem 0.8rem;
    overflow-wrap: anywhere;
  }
  .details .name {
    overflow-wrap: anywhere;
  }
  .mono {
    font-family: var(--font-mono);
    font-size: 0.8rem;
  }
  @container (max-width: 640px) {
    .head {
      display: none;
    }
    .crow {
      grid-template-columns: minmax(0, 1fr) auto 1rem;
      grid-template-areas:
        "dom sp chev"
        "dev sp chev"
        "way by chev";
      gap: 0.1rem 0.7rem;
      padding: 0.55rem 0.8rem;
    }
    .dom {
      grid-area: dom;
    }
    .dev {
      grid-area: dev;
      color: var(--text-2);
      font-size: 0.82rem;
    }
    .grp,
    .way,
    .proto {
      display: none;
    }
    .gw {
      display: block;
      grid-area: way;
      color: var(--text-2);
      font-size: 0.82rem;
    }
    .sp {
      grid-area: sp;
    }
    .by {
      grid-area: by;
    }
    .chev {
      grid-area: chev;
    }
    .fold .crow {
      grid-template-areas:
        "dom sp"
        "cnt by";
      grid-template-columns: minmax(0, 1fr) auto;
    }
    .fold .crow .dom {
      grid-column: auto;
      grid-area: dom;
    }
    .fold .cnt {
      grid-column: auto;
      grid-area: cnt;
    }
    .fold .sp {
      grid-column: auto;
    }
    .details {
      padding-left: 0.8rem;
    }
  }
</style>
