import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

/*
 * The gateway serves exactly one console file (`GET /` -> gateway/app/static/index.html)
 * and the Python self-test parses that file's route tables, so the build has to stay a
 * single self-contained HTML document: no asset directory, no extra route, no CDN.
 * The bundle is emitted unminified on purpose — main.py::console_drift_checks reads
 * `var API = {` / `var LINKS = {` and every `call("…")` site out of the shipped bytes.
 */
function singleFile(): Plugin {
  return {
    name: "popopx-single-file",
    apply: "build",
    enforce: "post",
    generateBundle(_options, bundle) {
      const htmlFile = Object.values(bundle).find(
        (file) => file.type === "asset" && file.fileName.endsWith(".html"),
      );
      if (!htmlFile || htmlFile.type !== "asset") {
        this.error("single-file: the HTML entry is missing from the bundle");
        return;
      }
      let html = String(htmlFile.source);

      for (const [fileName, file] of Object.entries(bundle)) {
        if (file.type === "chunk" && (file.isEntry || file.fileName.endsWith(".js"))) {
          const pattern = new RegExp(
            `<script[^>]*src="[^"]*${escapeRe(fileName)}"[^>]*></script>`,
          );
          if (!pattern.test(html)) continue;
          const code = file.code.replaceAll("</script", "<\\/script");
          html = html.replace(pattern, () => `<script type="module">\n${code}\n</script>`);
          delete bundle[fileName];
        }
        if (file.type === "asset" && file.fileName.endsWith(".css")) {
          const pattern = new RegExp(
            `<link[^>]*href="[^"]*${escapeRe(fileName)}"[^>]*>`,
          );
          if (!pattern.test(html)) continue;
          const css = String(file.source);
          if (css.includes("</style")) this.error("single-file: CSS contains a closing style tag");
          html = html.replace(pattern, () => `<style>\n${css}\n</style>`);
          delete bundle[fileName];
        }
      }
      html = html.replace(/<link[^>]*rel="modulepreload"[^>]*>/g, "");
      htmlFile.source = html;
    },
  };
}

function escapeRe(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export default defineConfig({
  plugins: [react(), singleFile()],
  build: {
    outDir: "../gateway/app/static",
    emptyOutDir: true,
    minify: false,
    modulePreload: false,
    cssCodeSplit: false,
    assetsInlineLimit: 100_000_000,
    rollupOptions: { output: { inlineDynamicImports: true } },
  },
  server: { port: 5199, host: "127.0.0.1" },
});
