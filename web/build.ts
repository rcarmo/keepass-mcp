import { copyFile, mkdir, rm } from "node:fs/promises";
import { join } from "node:path";

const rootDir = import.meta.dir;
const outDir = join(rootDir, "..", "pkg", "webui", "dist");

await rm(outDir, { recursive: true, force: true });
await mkdir(outDir, { recursive: true });

const result = await Bun.build({
  entrypoints: [join(rootDir, "src", "main.tsx")],
  outdir: outDir,
  naming: "app.js",
  target: "browser",
  format: "esm",
  minify: true,
  sourcemap: "none",
});

if (!result.success) {
  for (const log of result.logs) {
    console.error(log);
  }
  process.exit(1);
}

await copyFile(join(rootDir, "src", "index.html"), join(outDir, "index.html"));
await copyFile(join(rootDir, "src", "styles", "fluent.css"), join(outDir, "fluent.css"));
await copyFile(join(rootDir, "src", "favicon.svg"), join(outDir, "favicon.svg"));

console.log(`Built Preact Web UI bundle into ${outDir}`);
