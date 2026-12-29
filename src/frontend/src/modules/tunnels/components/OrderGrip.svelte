<script lang="ts">
  import { t } from "../../../data/locale.svelte";

  import { Grip } from "../../../components/ui/icons";

  let { label, item, onstep }: { label: string; item: string; onstep: (by: -1 | 1) => void } =
    $props();

  function key(event: KeyboardEvent) {
    const by = event.key === "ArrowUp" ? -1 : event.key === "ArrowDown" ? 1 : 0;
    if (!by) return;
    event.preventDefault();
    onstep(by);
  }
</script>

<button
  type="button"
  class="grip"
  aria-label={label}
  aria-keyshortcuts="ArrowUp ArrowDown"
  title={t("Drag, or press ↑ ↓")}
  data-order-grip={item}
  onkeydown={key}
>
  <Grip size={16} />
</button>

<style>
  .grip {
    position: relative;
    z-index: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 32px;
    padding: 0;
    border: 0;
    border-radius: 6px;
    background: none;
    color: var(--text-2);
    cursor: grab;
    user-select: none;
    -webkit-user-select: none;
    -webkit-user-drag: none;
    -webkit-touch-callout: none;
    touch-action: none;
  }
  .grip:hover {
    color: var(--text);
  }
  .grip:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }
</style>
