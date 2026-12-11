import { readFile } from "node:fs/promises";
import { svelte } from "@sveltejs/vite-plugin-svelte";
import { defineConfig, transformWithEsbuild } from "vite";
import { ViteMinifyPlugin } from "vite-plugin-minify";

export default defineConfig(() => ({
  plugins: [
    svelte({
      onwarn(warning, defaultHandler) {
        if (warning.code === "a11y_interactive_supports_focus") return;
        if (warning.code === "a11y_click_events_have_key_events") return;
        if (warning.code === "a11y_no_static_element_interactions") return;

        defaultHandler(warning);
      },
    }),
    ViteMinifyPlugin(),
    {
      name: "minify-static-pony",
      apply: "build",
      async generateBundle() {
        // Keep the existing classic script URL and optimize the copy shipped in dist.
        const source = await readFile(new URL("./static/pony.js", import.meta.url), "utf8");
        const { code } = await transformWithEsbuild(source, "pony.js", {
          minifyWhitespace: true,
          minifySyntax: true,
        });
        this.emitFile({ type: "asset", fileName: "pony.js", source: code });
      },
    },
  ],
  publicDir: "static",
  build: {
    cssTarget: "firefox115",
    emptyOutDir: true,
    target: "esnext",
    // assetsInlineLimit: 400000, // inline fonts
  },
}));
