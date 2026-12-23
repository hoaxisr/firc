<script lang="ts">
  import { Tabs } from "bits-ui";
  import { untrack } from "svelte";

  import { groupsBridge } from "../../data/groups-bridge.svelte";
  import { journalFocus } from "../../data/journal-focus.svelte";
  import { t } from "../../data/locale.svelte";
  import { tabRequest } from "../../data/tab-request.svelte";
  import GroupsView from "../../modules/groups/GroupsView.svelte";
  import JournalView from "../../modules/logs/JournalView.svelte";
  import RestartOverlay from "../../modules/settings/RestartOverlay.svelte";
  import { settings } from "../../modules/settings/settings.svelte";
  import SettingsView from "../../modules/settings/SettingsView.svelte";
  import TunnelsView from "../../modules/tunnels/TunnelsView.svelte";
  import DnsProxyWarning from "../DnsProxyWarning.svelte";
  import ConfirmDialog from "../feedback/ConfirmDialog.svelte";
  import Overlay from "../feedback/Overlay.svelte";
  import ScrollToTop from "../feedback/ScrollToTop.svelte";
  import SnowField from "../feedback/SnowField.svelte";
  import Toast from "../feedback/Toast.svelte";
  import HeaderSettings from "./HeaderSettings.svelte";

  import { journalViewFromPath, pathOfTab, tabFromPath } from "../../utils/tab-path";
  import { Cable, LayoutList, Logs, Menu, Settings } from "../ui/icons";

  const TAB_TITLES: Record<string, string> = {
    groups: "Groups",
    tunnels: "Tunnels",
    logs: "Journal",
    settings: "Settings",
  };
  let active_tab = $state(tabFromPath(location.pathname));
  let journal_view = $state(journalViewFromPath(location.pathname));
  let isMenuOpen = $state(false);
  let isRenderCompleteGroups = $state(false);
  let isRenderComplete = $derived(isRenderCompleteGroups);

  $effect(() => {
    const path = location.pathname;
    const moved =
      tabFromPath(path) !== active_tab ||
      (active_tab === "logs" && journalViewFromPath(path) !== journal_view);
    if (moved) history.pushState(null, "", pathOfTab(active_tab, journal_view));
  });

  $effect(() => {
    const onPop = () => {
      active_tab = tabFromPath(location.pathname);
      if (active_tab === "logs") journal_view = journalViewFromPath(location.pathname);
    };
    addEventListener("popstate", onPop);
    return () => removeEventListener("popstate", onPop);
  });

  let seenFocus = untrack(() => journalFocus.request?.seq ?? 0);
  $effect(() => {
    const request = journalFocus.request;
    if (!request || request.seq <= seenFocus) return;
    seenFocus = request.seq;
    active_tab = "logs";
  });

  let seenTab = untrack(() => tabRequest.request?.seq ?? 0);
  $effect(() => {
    const request = tabRequest.request;
    if (!request || request.seq <= seenTab) return;
    seenTab = request.seq;
    active_tab = request.tab;
    if (request.tab === "logs" && request.view) journal_view = request.view;
    if (request.tab === "groups" && groupsBridge.store) {
      groupsBridge.store.searchValue = request.search;
    }
  });

  const toggleMenu = () => (isMenuOpen = !isMenuOpen);
  const closeMenu = () => (isMenuOpen = false);
  const escapeMenu = (event: KeyboardEvent) => {
    if (isMenuOpen && event.key === "Escape") closeMenu();
  };
</script>

<svelte:window onkeydown={escapeMenu} />

<Toast />
<ConfirmDialog />
<DnsProxyWarning />
<Overlay />
{#if settings.overlay}
  <RestartOverlay />
{/if}
<ScrollToTop />
{#if [11, 0, 1].includes(new Date().getMonth())}
  <SnowField visible={isRenderComplete} />
{/if}

<main>
  <Tabs.Root bind:value={active_tab}>
    {#if isMenuOpen}
      <button
        type="button"
        class="menu-backdrop"
        aria-label={t("Close menu")}
        tabindex="-1"
        onclick={closeMenu}
      ></button>
    {/if}
    <nav>
      <div class="nav-left">
        <button
          type="button"
          class="mobile-dropdown-btn"
          aria-label={isMenuOpen ? "Close menu" : "Open menu"}
          aria-expanded={isMenuOpen}
          onclick={toggleMenu}
        >
          <span class="menu-morph" class:open={isMenuOpen} aria-hidden="true">
            <Menu size={24} />
          </span>
          <span class="mobile-title">{t(TAB_TITLES[active_tab])}</span>
        </button>

        <div class="tabs-panel" class:open={isMenuOpen}>
          <Tabs.List>
            <Tabs.Trigger value="groups" onclick={closeMenu}>
              <span class="tab-icon"><LayoutList size={24} /></span>
              {t("Groups")}
            </Tabs.Trigger>

            <Tabs.Trigger value="tunnels" onclick={closeMenu}>
              <span class="tab-icon"><Cable size={24} /></span>
              {t("Tunnels")}
            </Tabs.Trigger>

            <Tabs.Trigger value="logs" onclick={closeMenu}>
              <span class="tab-icon"><Logs size={24} /></span>
              {t("Journal")}
            </Tabs.Trigger>

            <Tabs.Trigger value="settings" onclick={closeMenu}>
              <span class="tab-icon"><Settings size={24} /></span>
              {t("Settings")}
            </Tabs.Trigger>
          </Tabs.List>
        </div>
      </div>

      <div class="header-settings" onclickcapture={closeMenu}>
        <HeaderSettings />
      </div>
    </nav>

    <article>
      <Tabs.Content value="groups">
        <GroupsView onRenderComplete={() => (isRenderCompleteGroups = true)} />
      </Tabs.Content>
      <Tabs.Content value="tunnels">
        <TunnelsView active={active_tab === "tunnels"} />
      </Tabs.Content>
      <Tabs.Content value="logs">
        <JournalView active={active_tab === "logs"} bind:view={journal_view} />
      </Tabs.Content>
      <Tabs.Content value="settings">
        <SettingsView active={active_tab === "settings"} />
      </Tabs.Content>
    </article>
  </Tabs.Root>
</main>

<style>
  main {
    display: flex;
    flex-direction: column;
    align-items: center;
    margin-bottom: 2rem;
    padding: 0.3rem;
  }

  :global([data-tabs-root]) {
    width: 100%;
    max-width: 1000px;
    display: flex;
    flex-direction: column;
  }

  article {
    width: 100%;
  }

  nav {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 1rem;
    width: 100%;
    max-width: 1000px;
    position: relative;
  }

  .nav-left {
    display: flex;
    align-items: center;
    gap: 0.4rem;
    flex: none;
  }

  .header-settings {
    display: flex;
    flex: 1 1 0;
    min-width: 0;
  }

  .mobile-dropdown-btn,
  .mobile-title,
  .menu-backdrop {
    display: none;
  }

  .tabs-panel {
    display: block;
    z-index: 10;
  }

  :global([data-tabs-list]) {
    display: flex;
    flex-direction: row;
    gap: 1rem;
    background: transparent;
  }

  :global([data-tabs-trigger]) {
    padding: 0.5rem 0.5rem;
    border: none;
    border-bottom: 2px solid transparent;
    font-size: 1.5rem;
    font-family: var(--font);
    background-color: transparent;
    color: var(--text-2);
    display: flex;
    align-items: center;
    gap: 0.5rem;
    cursor: pointer;
    white-space: nowrap;
    transition:
      color 0.2s,
      border-color 0.2s;
  }

  .tab-icon {
    display: flex;
  }

  :global([data-tabs-trigger][data-state="active"]) {
    color: var(--blue-light-extra);
    border-color: var(--blue-light-extra);
  }

  :global([data-tabs-trigger]:hover) {
    color: var(--text);
  }

  :global([data-tabs-content]) {
    padding-top: 1rem;
    outline: none;
  }

  @media (min-width: 701px) and (max-width: 960px) {
    :global([data-tabs-list]) {
      gap: 0.5rem;
    }

    :global([data-tabs-trigger]) {
      font-size: 1.15rem;
    }
  }

  @media (min-width: 701px) and (max-width: 820px) {
    .tab-icon {
      display: none;
    }
  }

  @media (max-width: 700px) {
    .mobile-dropdown-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 0.4rem;
      padding: 0.5rem;
      border: 0;
      background: transparent;
      color: var(--text);
      cursor: pointer;
      user-select: none;
      -webkit-tap-highlight-color: transparent;
    }

    main {
      padding: 0.3rem 0.6rem;
    }

    nav {
      z-index: 11;
      gap: 0.4rem;
    }

    .mobile-title {
      display: block;
      font-size: 1.15rem;
      font-weight: 600;
      color: var(--text);
      white-space: nowrap;
    }

    .menu-backdrop {
      display: block;
      position: fixed;
      inset: 0;
      z-index: 9;
      border: 0;
      padding: 0;
      background: rgba(0, 0, 0, 0.45);
    }

    .tabs-panel {
      position: absolute;
      top: calc(100% + 0.3rem);
      left: 0;
      width: min(16rem, 100%);
      background: var(--bg-light);
      border: 1px solid var(--border-light);
      border-radius: 0.75rem;
      box-shadow: var(--shadow-popover);
      padding: 0.35rem;
      display: flex;
      flex-direction: column;
      opacity: 0;
      visibility: hidden;
      pointer-events: none;
      transition: none;
    }

    .tabs-panel.open {
      opacity: 1;
      visibility: visible;
      pointer-events: auto;
      transform: translateY(0);
      transition:
        opacity 160ms ease,
        transform 160ms ease,
        visibility 0s linear 0s;
    }

    @supports selector(:has(*)) {
      @starting-style {
        .tabs-panel.open {
          transform: translateY(-10px);
        }
      }
    }

    :global([data-tabs-list]) {
      flex-direction: column;
      gap: 0.15rem;
      align-items: stretch;
    }

    :global([data-tabs-trigger]) {
      font-size: 1.1rem;
      font-weight: 500;
      border-bottom: none;
      border-radius: 0.5rem;
      padding: 0.65rem 0.75rem;
      width: 100%;
      justify-content: flex-start;
      gap: 0.75rem;
      line-height: 1;
    }

    :global([data-tabs-trigger][data-state="active"]) {
      background: color-mix(in oklab, var(--accent) 14%, transparent);
    }

    :global([data-tabs-trigger]:hover) {
      background: var(--bg-light-extra);
    }

    .tab-icon :global(svg) {
      width: 20px;
      height: 20px;
    }
  }

  .menu-morph {
    --icon: 24px;
    --dur-move: 170ms;
    --dur-fade: 110ms;
    --ease: cubic-bezier(0.2, 0.8, 0.2, 1);
    --offset: calc(var(--icon) * 7 / 24);
    --xscale: 1.08;

    width: var(--icon);
    height: var(--icon);
    display: inline-block;
  }

  .menu-morph :global(svg) {
    width: var(--icon);
    height: var(--icon);
    display: block;
  }

  .menu-morph :global(path) {
    vector-effect: non-scaling-stroke;
    transform-box: fill-box;
    transform-origin: center;
    will-change: transform, opacity;

    transition-property: transform, opacity;
    transition-duration: var(--dur-move), var(--dur-fade);
    transition-timing-function: var(--ease), ease-out;
  }

  .menu-morph:not(.open) :global(path:nth-child(2)) {
    transition-delay: 60ms, 0ms;
  }

  .menu-morph.open :global(path:nth-child(1)) {
    transform: translateY(var(--offset)) rotate(45deg) scale(var(--xscale));
  }

  .menu-morph.open :global(path:nth-child(3)) {
    transform: translateY(calc(var(--offset) * -1)) rotate(-45deg) scale(var(--xscale));
  }

  .menu-morph.open :global(path:nth-child(2)) {
    opacity: 0;
    transform: scaleX(0);
    transition-delay: 0ms, 0ms;
  }

  @media (prefers-reduced-motion: reduce) {
    .menu-morph :global(path),
    .tabs-panel.open {
      transition: none !important;
    }
  }
</style>
