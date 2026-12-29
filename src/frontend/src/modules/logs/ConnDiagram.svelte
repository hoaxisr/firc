<script lang="ts">
  import { locale, t } from "../../data/locale.svelte";

  import { counted } from "../../utils/plural";
  import { formatSize } from "../tunnels/sub-usage";
  import {
    isPick,
    layoutDiagram,
    TRAFFIC_WINDOW_MS,
    type DLink,
    type DNode,
    type Pick,
    type Row,
  } from "./connections";

  let {
    rows,
    seconds,
    pick,
    onpick,
  }: {
    rows: Row[];
    seconds: number;
    pick: (Pick & { label: string }) | null;
    onpick: (p: (Pick & { label: string }) | null) => void;
  } = $props();

  const MAX = 6;
  const HEIGHT = 200;
  const GAP = 18;
  const BAR = 8;
  const PAD = 10;

  let width = $state(0);
  let hoverId = $state<string | null>(null);

  let before: string[] = [];

  const layout = $derived.by(() => {
    const next = layoutDiagram(rows, MAX, HEIGHT, GAP, before);
    before = next.nodes.map((n) => n.id);
    return next;
  });
  const clock = $derived(
    `${Math.floor(seconds / 60)}:${String(Math.floor(seconds % 60)).padStart(2, "0")}`,
  );
  const hover = $derived(layout.links.find((l) => l.id === hoverId) ?? null);
  const anyPicked = $derived(layout.links.some((l) => isPick(l, pick)));
  const xs = $derived([0, Math.round(width * 0.36), Math.round(width * 0.7)]);
  const room = $derived([xs[1] - BAR - 18, xs[2] - xs[1] - BAR - 18, width - xs[2] - BAR - 10]);
  const twins = $derived.by(() => {
    const seen = new Map<string, number>();
    for (const n of layout.nodes)
      seen.set(`${n.col}|${n.label}`, (seen.get(`${n.col}|${n.label}`) ?? 0) + 1);
    return seen;
  });

  const nameOf = (n: DNode) =>
    n.more ? t("{n} more").replace("{n}", () => String(n.more)) : n.label;

  const fullName = (n: DNode) =>
    !n.more && n.detail && (twins.get(`${n.col}|${n.label}`) ?? 0) > 1
      ? `${n.label} (${n.detail})`
      : nameOf(n);

  function fit(text: string, px: number): string {
    const chars = Math.max(4, Math.floor(px / 7.2));
    const points = Array.from(text);
    return points.length > chars ? `${points.slice(0, chars - 1).join("")}…` : text;
  }

  const bytesText = (down: number, up: number) =>
    `↓ ${formatSize(down, t)} · ↑ ${formatSize(up, t)}`;

  const tipOf = (l: DLink) =>
    `${fullName(l.from)} → ${fullName(l.to)}: ${bytesText(l.down, l.up)}, ${counted(
      l.count,
      locale.current,
      t("{n} connection"),
      t("{n} connections (2-4)"),
      t("{n} connections"),
    )}`;

  function pathOf(l: DLink): string {
    const x1 = xs[l.from.col] + BAR;
    const x2 = xs[l.to.col];
    const y1 = PAD + l.y1 + l.w / 2;
    const y2 = PAD + l.y2 + l.w / 2;
    const m = (x1 + x2) / 2;
    return `M${x1} ${y1}C${m} ${y1} ${m} ${y2} ${x2} ${y2}`;
  }

  function choose(l: DLink) {
    onpick(
      isPick(l, pick)
        ? null
        : {
            cols: [l.from.col, l.to.col],
            keys: [l.from.keys, l.to.keys],
            label: `${fullName(l.from)} → ${fullName(l.to)}`,
          },
    );
  }
</script>

<div class="diagram" bind:clientWidth={width}>
  <div class="dh">
    <span class="dt">{t("Traffic in the last 5 minutes")}</span>
    {#if seconds > 0 && seconds < TRAFFIC_WINDOW_MS / 1000 - 5}
      <span class="got">{t("collected: {time}").replace("{time}", () => clock)}</span>
    {/if}
    <span class="cols" aria-hidden="true">{t("device → group → way out")}</span>
  </div>
  {#if layout.nodes.length === 0}
    <p class="still">
      {seconds > 0 ? t("Nothing went through in this time.") : t("Collecting…")}
    </p>
  {:else if width > 0}
    <svg
      {width}
      height={HEIGHT + PAD * 2}
      role="group"
      aria-label={t("Traffic in the last 5 minutes")}
    >
      {#each layout.links as l (l.id)}
        <path
          class="line"
          d={pathOf(l)}
          stroke-width={Math.max(1.5, l.w)}
          class:sel={isPick(l, pick)}
          class:dim={anyPicked && !isPick(l, pick)}
          class:hot={hoverId === l.id}
        />
      {/each}
      {#each layout.links as l (l.id)}
        <path
          class="hit"
          d={pathOf(l)}
          stroke-width={Math.max(12, l.w)}
          role="button"
          tabindex="0"
          aria-label={tipOf(l)}
          aria-pressed={isPick(l, pick)}
          onpointerenter={() => (hoverId = l.id)}
          onpointerleave={() => hoverId === l.id && (hoverId = null)}
          onfocus={() => (hoverId = l.id)}
          onblur={() => hoverId === l.id && (hoverId = null)}
          onclick={() => choose(l)}
          onkeydown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              choose(l);
            }
          }}
        />
      {/each}
      {#each layout.nodes as n (n.id)}
        {@const top = PAD + n.y}
        {@const h = Math.max(2, n.h)}
        <rect x={xs[n.col]} y={top} width={BAR} height={h} rx="2"><title>{fullName(n)}</title></rect
        >
        <text x={xs[n.col] + BAR + 8} y={top + h / 2 + 4} class:more={n.more > 0} aria-hidden="true"
          >{fit(fullName(n), room[n.col] - 64)}<tspan class="v" dx="6"
            >{formatSize(n.value, t)}</tspan
          ></text
        >
      {/each}
    </svg>
  {/if}
  <p class="tip" aria-live="polite">
    {hover
      ? tipOf(hover)
      : layout.nodes.length > 0
        ? t("Click a line to show only its connections")
        : ""}
  </p>
</div>

<style>
  .diagram {
    padding: 0.7rem 0.9rem 0.2rem;
    border-bottom: 1px solid var(--bg-light-extra);
  }
  .dh {
    display: flex;
    gap: 1rem;
    align-items: baseline;
    margin-bottom: 0.3rem;
  }
  .dt {
    font-weight: 600;
  }
  .got {
    color: var(--text-2);
    font-size: 0.82rem;
  }
  .cols {
    margin-left: auto;
    color: var(--text-2);
    font-size: 0.82rem;
  }
  svg {
    display: block;
    overflow: visible;
  }
  .line {
    fill: none;
    stroke: var(--accent);
    stroke-opacity: 0.3;
    pointer-events: none;
  }
  .line.hot,
  .line.sel {
    stroke-opacity: 0.65;
  }
  .line.dim {
    stroke-opacity: 0.12;
  }
  .line.dim.hot {
    stroke-opacity: 0.4;
  }
  .hit {
    fill: none;
    stroke: transparent;
    cursor: pointer;
    outline: none;
  }
  .hit:focus-visible {
    stroke: var(--text);
    stroke-opacity: 0.18;
    stroke-dasharray: 6 4;
  }
  rect {
    fill: var(--text-2);
  }
  text {
    pointer-events: none;
    fill: var(--text);
    font: 0.82rem var(--font);
    paint-order: stroke;
    stroke: var(--bg-light);
    stroke-width: 4px;
    stroke-linejoin: round;
  }
  text.more {
    fill: var(--text-2);
  }
  .v {
    fill: var(--text-2);
    font-size: 0.74rem;
  }
  .still,
  .tip {
    margin: 0.3rem 0 0.5rem;
    min-height: 1.2rem;
    color: var(--text-2);
    font-size: 0.85rem;
  }
</style>
