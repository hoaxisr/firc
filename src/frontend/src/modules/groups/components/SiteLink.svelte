<script lang="ts">
  import { t } from "../../../data/locale.svelte";

  import { ExternalLink } from "../../../components/ui/icons";

  let { href }: { href: string } = $props();

  const label = $derived(
    t("Open {name} in a new tab").replace("{name}", () => href.slice("https://".length, -1)),
  );
</script>

<a
  class="site-link"
  {href}
  target="_blank"
  rel="noopener noreferrer"
  aria-label={label}
  title={label}><ExternalLink size={16} /></a
>

<style>
  .site-link {
    display: inline-flex;
    flex: none;
    margin: -0.25rem 0;
    padding: 0.25rem;
    border-radius: 0.3rem;
    color: var(--text-2);
    opacity: 0;
  }

  :global(:where(.rule-row, .list-rule-row):is(:hover, :focus-within)) .site-link {
    opacity: 0.7;
  }

  .site-link:hover,
  .site-link:focus-visible {
    color: var(--accent);
    opacity: 1;
  }

  .site-link:focus-visible {
    outline: 2px solid var(--accent);
  }

  @media (hover: none), (max-width: 700px) {
    .site-link {
      opacity: 0.6;
    }
  }
</style>
