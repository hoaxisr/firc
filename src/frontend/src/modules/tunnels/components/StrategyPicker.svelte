<script lang="ts">
  import Button from "../../../components/ui/Button.svelte";
  import Select from "../../../components/ui/Select.svelte";
  import { t } from "../../../data/locale.svelte";
  import type { TunnelsStore } from "../tunnels.svelte";

  import {
    appliedMatchesSavedOf,
    appliedWhyOf,
    applyChipText,
    draftChangedOf,
    draftModeOf,
    draftStateOf,
    findStrategy,
    manualProtocolLines,
    protocolsText,
    savedModeOf,
    strategyApplyStateOf,
    strategyDisabledReason,
    strategyNameOf,
    strategyOptions,
    strategyProblem,
    strategySelectable,
  } from "../strategies";
  import type { ClientTunnel } from "../tunnels-data";

  let {
    store,
    tunnel = $bindable(),
    fallbackConfigured = false,
    fallbackLabel = "",
  }: {
    store: TunnelsStore;
    tunnel: ClientTunnel;
    fallbackConfigured?: boolean;
    fallbackLabel?: string;
  } = $props();

  const modeOptions = $derived([
    { value: "auto", label: t("Auto") },
    { value: "manual", label: t("Manual") },
  ]);

  const draftMode = $derived(draftModeOf(tunnel));
  const draftStrategy = $derived(tunnel.strategy ?? "");
  const saved = $derived(store.isSaved(tunnel.id));
  const savedTunnel = $derived(store.savedOf(tunnel.id));
  const savedMode = $derived(savedModeOf(savedTunnel));
  const savedStrategy = $derived(savedTunnel?.strategy ?? "");
  const live = $derived(store.stateOf(tunnel.id));
  const appliedMode = $derived(live?.appliedStrategyMode ?? null);
  const appliedStrategy = $derived(live?.appliedStrategy ?? "");
  const draftChanged = $derived(draftChangedOf(tunnel, savedTunnel));
  const draftState = $derived(draftStateOf(tunnel, savedTunnel));
  const draftStateText = $derived(
    draftState === "not_saved_yet"
      ? t("Not saved yet")
      : draftState === "not_saved"
        ? t("Not saved")
        : t("Saved"),
  );
  const problem = $derived(strategyProblem(tunnel, store.strategies, store.strategiesLoaded, t));
  const selectedEntry = $derived(findStrategy(store.strategies, draftStrategy));
  const options = $derived(
    strategyOptions(store.strategies, draftStrategy, store.strategiesLoaded, t),
  );
  const lines = $derived(
    draftMode === "manual" && selectedEntry
      ? manualProtocolLines(
          selectedEntry,
          { configured: fallbackConfigured, label: fallbackLabel },
          t,
        )
      : null,
  );
  const draftWarning = $derived.by(() => {
    if (draftMode !== "manual" || !draftStrategy || !store.strategiesLoaded) return "";
    if (!selectedEntry) return t("This strategy is not in the catalog");
    if (!strategySelectable(selectedEntry)) return strategyDisabledReason(selectedEntry, t);
    return "";
  });
  const rawApplyState = $derived(strategyApplyStateOf(live));
  const applyState = $derived(
    rawApplyState === "applied" && !appliedMatchesSavedOf(savedTunnel, live)
      ? "not_applied"
      : rawApplyState,
  );
  const chipText = $derived(applyState ? applyChipText(applyState, t) : "");
  const applyWhy = $derived(appliedWhyOf(live));
  const appliedName = $derived(strategyNameOf(store.strategies, appliedStrategy));
  const savedName = $derived(strategyNameOf(store.strategies, savedStrategy));
  const showAutoNotice = $derived(
    draftMode === "manual" && appliedMode === "auto" && savedMode !== "manual",
  );
  const showManualNotice = $derived(appliedMode === "manual" && draftChanged && saved);
  const errorId = $derived(`desync-strategy-error-${tunnel.id}`);

  function pickMode(value: string) {
    if (value === "manual") {
      if (tunnel.strategyMode === "manual") return;
      tunnel.strategyMode = "manual";
      return;
    }
    if (tunnel.strategyMode === undefined && tunnel.strategy === undefined) return;
    delete tunnel.strategyMode;
    delete tunnel.strategy;
  }

  function pickStrategy(value: string) {
    if (value === "") delete tunnel.strategy;
    else tunnel.strategy = value;
  }
</script>

<!--
  Test selectors: section [data-desync-strategy]; mode Select [data-desync-mode]; strategy Select
  [data-desync-strategy-select]; problem [data-desync-strategy-error]; catalog error
  [data-desync-strategies-error]; draft [data-desync-draft] + [data-desync-draft-state];
  warning [data-desync-strategy-warning]; saved [data-desync-saved]; applied [data-desync-applied];
  chip [data-desync-apply-chip] + [data-desync-apply-state]; why [data-desync-apply-why];
  notice [data-desync-applied-notice].
-->
<section class="sec" data-desync-strategy>
  <div class="sec-h">
    <span>{t("Strategy")}</span>
  </div>

  <div class="row">
    <div class="label">
      <div class="name">{t("Mode")}</div>
      <div class="hint">
        {draftMode === "manual"
          ? t("The tunnel uses only the chosen strategy and keeps no strategy memory")
          : t("The tunnel tries strategies of both engines and remembers what works for each name")}
      </div>
    </div>
    <div class="controls">
      <span class="field">
        <Select
          ariaLabel={t("Mode")}
          options={modeOptions}
          selected={draftMode}
          onValueChange={pickMode}
          data-desync-mode
        />
      </span>
    </div>
  </div>

  {#if draftMode === "manual"}
    <div class="row">
      <div class="label">
        <div class="name">{t("Strategy")}</div>
      </div>
      <div class="controls">
        <span class="field">
          <Select
            ariaLabel={t("Strategy")}
            {options}
            selected={draftStrategy}
            placeholder={t("Choose a strategy")}
            onValueChange={pickStrategy}
            disabled={!store.strategiesLoaded}
            describedby={problem ? errorId : undefined}
            data-desync-strategy-select
          />
        </span>
      </div>
    </div>

    {#if store.strategiesError}
      <div class="inline-error" data-desync-strategies-error>
        <span class="hint bad">{t("Could not load strategies")}</span>
        <Button
          small
          aria-label={t("Retry")}
          onclick={() => void store.loadStrategies(true)}
          data-desync-strategies-retry
        >
          {t("Retry")}
        </Button>
      </div>
    {/if}

    {#if problem}
      <div
        class="hint bad hint-pad"
        role="alert"
        tabindex="-1"
        id={errorId}
        data-desync-strategy-error
      >
        {problem.error}
      </div>
    {/if}

    {#if lines}
      <div class="protocol-lines" data-desync-protocol-lines>
        <div class="hint" data-desync-protocol="tcp">{lines.tcp}</div>
        <div class="hint" data-desync-protocol="udp">{lines.udp}</div>
      </div>
    {/if}
  {/if}

  <div class="summary" data-desync-draft>
    <div class="summary-head">
      <span class="summary-title"
        >{t("Mode")}: {draftMode === "manual" ? t("Manual") : t("Auto")}</span
      >
      <span class="chip" data-desync-draft-state={draftState}>{draftStateText}</span>
    </div>
    {#if draftMode === "manual"}
      {#if selectedEntry}
        <div class="summary-line">
          <strong>{selectedEntry.name}</strong>
          <span class="tag">{selectedEntry.engine === "desync2" ? "Desync2" : "Desync1"}</span>
          <span class="hint">{protocolsText(selectedEntry.protocols)}</span>
        </div>
        {#if selectedEntry.tags.length > 0}
          <div class="hint">{selectedEntry.tags.map((tag) => `#${tag}`).join(" · ")}</div>
        {/if}
        {#if selectedEntry.description}
          <div class="hint">{selectedEntry.description}</div>
        {/if}
      {:else if draftStrategy}
        <div class="summary-line"><span class="mono-id">{draftStrategy}</span></div>
      {/if}
      {#if draftWarning}
        <div class="hint bad" role="alert" data-desync-strategy-warning>{draftWarning}</div>
      {/if}
    {/if}
  </div>

  <div class="summary" data-desync-saved>
    {#if !savedTunnel}
      <div class="hint">{t("Not saved yet")}</div>
    {:else}
      <div class="summary-head">
        <span class="summary-title">{t("Saved")}</span>
      </div>
      <div class="summary-line">
        {t("Saved mode: {mode}").replace("{mode}", () =>
          savedMode === "manual" ? t("Manual") : t("Auto"),
        )}
      </div>
      {#if savedMode === "manual"}
        <div class="summary-line">
          {t("Saved strategy: {name}").replace("{name}", () => savedName)}
        </div>
      {/if}
    {/if}
  </div>

  <div class="summary applied" data-desync-applied>
    {#if appliedMode === "auto"}
      <div class="summary-line">
        {t("Applied mode: {mode}").replace("{mode}", () => t("Auto"))}
      </div>
    {:else if appliedMode === "manual"}
      <div class="summary-line">
        {t("Applied strategy: {name}").replace("{name}", () => appliedName)}
      </div>
    {:else}
      <div class="hint" data-desync-applied-none>{t("No applied configuration")}</div>
    {/if}
    {#if applyState}
      <div class="summary-head">
        <span class="chip apply" data-desync-apply-chip data-desync-apply-state={applyState}
          >{chipText}</span
        >
        {#if applyWhy}
          <span class="hint bad apply-why" data-desync-apply-why>{applyWhy}</span>
        {/if}
      </div>
    {/if}
    {#if showAutoNotice}
      <div class="hint" data-desync-applied-notice>
        {t("The saved tunnel is still Auto until you save; its strategy memory is kept")}
      </div>
    {/if}
    {#if showManualNotice}
      <div class="hint" data-desync-applied-notice>
        {t("The saved tunnel still uses {name} until you save").replace(
          "{name}",
          () => appliedName,
        )}
      </div>
    {/if}
  </div>
</section>

<style>
  .sec-h {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    padding: 8px 14px;
    font-weight: 600;
    font-size: 1.05rem;
    background: var(--bg-light);
  }
  .row {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 320px;
    align-items: center;
    gap: 24px;
    padding: 12px;
    border-top: 1px solid var(--bg-light);
  }
  .label {
    min-width: 0;
  }
  .name {
    font-weight: 600;
  }
  .hint {
    font-size: 0.85rem;
    color: var(--text-2);
    overflow-wrap: anywhere;
  }
  .hint.bad {
    color: var(--red);
  }
  .controls {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
    min-width: 0;
  }
  .field {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    max-width: 100%;
  }
  .field :global([data-select-root]),
  .field :global(.select-wrap) {
    min-width: 0;
    max-width: 100%;
  }
  .field :global([data-select-trigger]) {
    min-width: 0;
    max-width: 100%;
    overflow: hidden;
  }
  .field :global(.selected),
  .field :global(.selected-text),
  .field :global(.selected-value) {
    min-width: 0;
    max-width: 100%;
  }
  .hint-pad {
    padding: 0 14px 10px;
  }
  .inline-error {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
    padding: 0 14px 10px;
  }
  .protocol-lines {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 0 14px 10px;
  }
  .summary {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 10px 14px;
    border-top: 1px solid var(--bg-light);
    overflow-wrap: anywhere;
  }
  .summary.applied {
    border-top-color: var(--bg-light-extra);
  }
  .summary-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }
  .summary-title {
    font-weight: 600;
    font-size: 0.9rem;
  }
  .summary-line {
    font-size: 0.9rem;
    overflow-wrap: anywhere;
  }
  .chip {
    font-size: 0.75rem;
    font-weight: 600;
    padding: 2px 8px;
    border-radius: 1rem;
    background: var(--bg-light-extra);
    color: var(--text-2);
  }
  .tag {
    font-size: 0.75rem;
    color: var(--text-2);
    opacity: 0.85;
  }
  .mono-id {
    font-family: var(--font-mono, monospace);
    font-size: 0.8rem;
    overflow-wrap: anywhere;
    word-break: break-all;
  }
  .apply-why {
    flex: 1 1 240px;
    min-width: 0;
  }
  @media (max-width: 700px) {
    .row {
      grid-template-columns: 1fr;
      gap: 8px;
    }
  }
</style>
