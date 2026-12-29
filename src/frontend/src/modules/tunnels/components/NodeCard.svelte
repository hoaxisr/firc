<script lang="ts">
  import { onDestroy } from "svelte";

  import Button from "../../../components/ui/Button.svelte";
  import GenericDialog from "../../../components/ui/GenericDialog.svelte";
  import { t } from "../../../data/locale.svelte";
  import type { TunnelsStore } from "../tunnels.svelte";

  import { LoaderCircle, TriangleAlert } from "../../../components/ui/icons";
  import type { TunnelNodeState, TunnelPreviewRow } from "../../../types";
  import { toast } from "../../../utils/events";
  import {
    nodeFacts,
    nodeLook,
    switchFailure,
    switchGate,
    switchOutcome,
    switchWait,
  } from "../node-card";
  import { checkView, latencyOf, probeWins, type ProbeSeen } from "../tunnel-editor";
  import type { ClientTunnel } from "../tunnels-data";

  type Props = {
    store: TunnelsStore;
    tunnel: ClientTunnel;
    row: TunnelPreviewRow;
    live: TunnelNodeState | undefined;
    probe: ProbeSeen | undefined;
    now: number;
    stateAge: number;
    onclose: () => void;
  };

  let { store, tunnel, row, live, probe, now, stateAge, onclose }: Props = $props();

  let phase = $state<"idle" | "sending" | "waiting">("idle");
  let verdict = $state<"" | "node" | "router">("");
  let refusal = $state("");
  let after = Infinity;
  let failure = $state("");
  let started = 0;
  let clock = $state(0);
  let alive = true;
  let ticker: ReturnType<typeof setInterval> | null = null;

  const saved = $derived(store.savedOf(tunnel.id));
  const excluded = $derived(tunnel.exclude.includes(row.key));
  const facts = $derived(row.info ? nodeFacts(row.info, t) : []);
  const look = $derived(nodeLook(row, excluded, live, now, t));
  const latency = $derived.by(() => {
    if (probeWins(probe, live?.check)) {
      const ms = latencyOf(probe);
      return ms === null ? "" : `${ms} ${t("ms")}`;
    }
    return live?.check?.ok ? checkView(live.check, stateAge, t).main : "";
  });
  const sub = $derived(
    [row.source === "link" ? t("link") : row.source, row.skipReason ? "" : look.text, latency]
      .filter(Boolean)
      .join(" · "),
  );
  const busy = $derived(phase !== "idle" && verdict === "");
  const watching = $derived(phase === "waiting");
  const gate = $derived(
    phase !== "idle"
      ? ""
      : switchGate(saved, store.stateOf(tunnel.id), store.statesAt > 0, row, excluded, t),
  );

  $effect(() => {
    if (!watching) return;
    void clock;
    const outcome = switchOutcome(live, store.statesSeq > after);
    if (outcome === "active") return done();
    if (verdict === "node") return;
    if (outcome === "failed") {
      failure = switchFailure(live?.hand?.code, t);
      verdict = "node";
    } else {
      const wait = switchWait(performance.now(), started, store.statesAt);
      if (wait !== "wait") verdict = wait;
    }
  });

  onDestroy(() => {
    alive = false;
    stop();
  });

  function stop() {
    if (ticker) clearInterval(ticker);
    ticker = null;
  }

  function done() {
    stop();
    phase = "idle";
    toast.success(t("The tunnel switched to {name}").replace("{name}", () => row.name));
    onclose();
  }

  async function go() {
    if (busy) return;
    stop();
    refusal = "";
    verdict = "";
    failure = "";
    after = Infinity;
    phase = "sending";
    started = performance.now();
    const answer = await store.switchNode(tunnel.id, row.key);
    if (!alive) return;
    if (typeof answer === "string") {
      refusal = answer;
      phase = "idle";
      return;
    }
    if (answer.active) return done();
    after = answer.after;
    phase = "waiting";
    ticker = setInterval(() => (clock = performance.now()), 1000);
  }
</script>

<GenericDialog
  open={true}
  title={row.name}
  maxWidth={460}
  contentClass="node-card"
  on:close={onclose}
>
  <div slot="body" class="card" data-node-card={row.key}>
    {#if sub}<div class="sub">{sub}</div>{/if}
    {#if row.skipReason}
      <p class="skip" data-node-skip>{row.skipReason}</p>
    {/if}
    {#if facts.length > 0}
      <dl>
        {#each facts as fact (fact.label)}
          <dt>{fact.label}</dt>
          <dd>{fact.value}</dd>
        {/each}
      </dl>
    {:else if !row.skipReason}
      <p class="why">{t("The router gave no details for this node")}</p>
    {/if}
    {#if row.info?.insecure}
      <p class="warn"><TriangleAlert size={15} />{t("The node's certificate is not checked")}</p>
    {/if}
    {#if verdict === "node"}
      <div class="failed" role="alert">
        <p class="bad">{failure || switchFailure(undefined, t)}</p>
        {#if saved?.failback}
          <p>{t("It moves to this node by itself once the node answers")}</p>
        {/if}
      </div>
    {:else if verdict === "router"}
      <div class="failed" role="alert">
        <p class="bad">{t("The router does not answer")}</p>
      </div>
    {/if}
    {#if refusal}
      <p class="failed bad" role="alert">{refusal}</p>
    {/if}
    {#if gate}
      <p class="why" data-node-gate>{gate}</p>
    {:else if !verdict && gate === ""}
      <p class="note">
        {t(
          "New connections go through this node, open ones finish on the previous one. The node goes first in the list, and this is saved at once",
        )}
      </p>
    {/if}
  </div>
  <div slot="actions" class="buttons">
    <Button type="button" onclick={onclose}>{t("Close")}</Button>
    {#if !gate}
      <Button
        type="button"
        class="primary"
        aria-busy={busy}
        inactive={busy || gate === null}
        onclick={() => void go()}
      >
        {#if busy}
          <span class="spin"><LoaderCircle size={16} /></span>{t("Waiting for the node…")}
        {:else if verdict}
          {t("Try again")}
        {:else}
          {t("Switch to this node")}
        {/if}
      </Button>
    {/if}
  </div>
</GenericDialog>

<style>
  .card {
    display: flex;
    flex-direction: column;
    gap: 0.75rem;
  }
  .sub {
    color: var(--text-2);
    font-size: 0.85rem;
    overflow-wrap: anywhere;
  }
  dl {
    display: grid;
    grid-template-columns: minmax(6rem, auto) minmax(0, 1fr);
    column-gap: 1.25rem;
    margin: 0;
    font-size: 0.92rem;
  }
  dt,
  dd {
    margin: 0;
    padding: 0.4rem 0;
    border-top: 1px solid var(--bg-light-extra);
  }
  dt {
    color: var(--text-2);
  }
  dd {
    overflow-wrap: anywhere;
    user-select: text;
    -webkit-user-select: text;
  }
  p {
    margin: 0;
  }
  .note,
  .why {
    color: var(--text-2);
    font-size: 0.85rem;
  }
  .skip {
    color: var(--red);
    font-size: 0.9rem;
    overflow-wrap: anywhere;
  }
  .warn {
    display: flex;
    align-items: center;
    gap: 0.4rem;
    color: var(--orange);
    font-size: 0.88rem;
  }
  .warn :global(svg) {
    flex: none;
  }
  .failed {
    display: flex;
    flex-direction: column;
    gap: 0.25rem;
    color: var(--text-2);
    font-size: 0.9rem;
  }
  .bad {
    color: var(--red);
  }
  .buttons {
    display: flex;
    flex-wrap: wrap;
    justify-content: flex-end;
    gap: 0.6rem;
  }
  .buttons :global(button) {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 0.4rem;
  }
  .spin {
    display: inline-flex;
    animation: spin 1s linear infinite;
  }
  @keyframes spin {
    to {
      transform: rotate(360deg);
    }
  }
  @media (max-width: 600px) {
    .buttons {
      flex-direction: column-reverse;
      align-items: stretch;
      width: 100%;
    }
  }
</style>
