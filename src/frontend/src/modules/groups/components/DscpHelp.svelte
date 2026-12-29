<script lang="ts">
  import Button from "../../../components/ui/Button.svelte";
  import GenericDialog from "../../../components/ui/GenericDialog.svelte";
  import Tooltip from "../../../components/ui/Tooltip.svelte";
  import { t } from "../../../data/locale.svelte";

  import { ClipboardCopy } from "../../../components/ui/icons";
  import { copyText } from "../../../utils/clipboard";
  import { toast } from "../../../utils/events";

  let { value }: { value: number } = $props();

  let open = $state(false);

  const policy = $derived(
    `New-NetQosPolicy -Name "firc-${value}" -AppPathNameMatchCondition "app.exe" -DSCPAction ${value} -NetworkProfile All`,
  );
  const NLA = String.raw`reg add "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\QoS" /v "Do not use NLA" /t REG_SZ /d 1 /f`;

  async function copy(text: string) {
    if (await copyText(text)) toast.success(t("Copied"));
    else toast.error(t("Could not copy to the clipboard"));
  }
</script>

{#snippet command(text: string)}
  <div class="command">
    <pre>{#each text.split(" ") as word, i}{i > 0 ? " " : ""}<span>{word}</span>{/each}</pre>
    <Tooltip value={t("Copy the command")}>
      <Button small type="button" onclick={() => copy(text)}><ClipboardCopy size={18} /></Button>
    </Tooltip>
  </div>
{/snippet}

<button type="button" class="help-link" onclick={() => (open = true)}>
  {t("How to mark a program")}
</button>

<GenericDialog
  {open}
  title={t("How to mark a program")}
  maxWidth={640}
  on:close={() => (open = false)}
>
  <div slot="body" class="help">
    <p>{t("Windows, in PowerShell run as administrator (app.exe is the program's file name):")}</p>
    {@render command(policy)}
    <p>{t("On a home computer, one more command and a restart:")}</p>
    {@render command(NLA)}
    <p>
      {t(
        "Linux and macOS: a torrent client can set the mark itself, enter {n} in its settings (ToS): that is the mark times 4.",
      ).replace("{n}", String(value * 4))}
    </p>
    <p>{t("Connections already open go as before: restart the program.")}</p>
    <p>{t("Wi-Fi may rewrite the mark: if it does not work, check over a cable.")}</p>
  </div>
</GenericDialog>

<style>
  .help-link {
    padding: 0;
    border: none;
    background: none;
    font: 400 0.85rem var(--font);
    text-align: left;
    color: var(--accent);
    cursor: pointer;
  }

  .help-link:hover {
    text-decoration: underline;
  }

  .help-link:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
    border-radius: 0.2rem;
  }

  .help {
    display: flex;
    flex-direction: column;
    gap: 0.75rem;
    min-width: 0;
  }

  p {
    margin: 0;
  }

  .command {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    align-items: start;
    gap: 0.4rem;
  }

  pre {
    margin: 0;
    padding: 0.6rem 0.75rem;
    border: 1px solid var(--bg-light-extra);
    border-radius: 0.5rem;
    background: var(--bg-dark-extra);
    font: 0.8rem/1.45 var(--font-mono);
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  pre span {
    display: inline-block;
    max-width: 100%;
  }
</style>
