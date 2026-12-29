import type { Page } from "@playwright/test";

export async function liveStream(page: Page, refuse = false) {
  await page.addInitScript((refused) => {
    const real = window.fetch;
    const say = { opened: 0, send: (_: string[]) => {}, end: () => {} };
    (window as any).stream = say;
    window.fetch = (input, init) => {
      if (!String(input).includes("/system/changes")) return real(input, init);
      say.opened++;
      if (refused) return Promise.resolve(new Response("", { status: 503 }));
      const body = new ReadableStream<Uint8Array>({
        start(out) {
          say.send = (changed) =>
            out.enqueue(new TextEncoder().encode(`data: ${JSON.stringify({ changed })}\n\n`));
          say.end = () => out.close();
          init?.signal?.addEventListener("abort", () => out.error(new Error("aborted")));
          say.send([]);
        },
      });
      return Promise.resolve(new Response(body, { status: 200 }));
    };
  }, refuse);
}

export const send = (page: Page, ...parts: string[]) =>
  page.evaluate((changed) => (window as any).stream.send(changed), parts);
