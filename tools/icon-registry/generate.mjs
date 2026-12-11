#!/usr/bin/env node
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

import sources from "../../src/frontend/src/modules/groups/icon-sources.json" with { type: "json" };

const readLocalTree = process.argv[2];
const qureSource =
  "Koolson/Qure/b16b260625f873266f6a6a9b88710132774997b8/IconSet/Color/";
const here = import.meta.dirname;
const groups = join(here, "../../src/frontend/src/modules/groups");

async function listFiles(source, base) {
  const [owner, repo, sha, ...parts] = base.split("/");
  const prefix = parts.join("/");
  const endpoint = `https://api.github.com/repos/${owner}/${repo}/git/trees/${sha}?recursive=1`;
  const tree = readLocalTree
    ? JSON.parse(await readFile(join(readLocalTree, `${source}.json`), "utf8"))
    : await fetch(endpoint, { signal: AbortSignal.timeout(45_000) }).then(
        (response) => {
          if (!response.ok)
            throw new Error(`${endpoint}: HTTP ${response.status}`);
          return response.json();
        },
      );

  if (tree.sha !== sha || tree.truncated !== false) {
    throw new Error(`${source}: expected a complete Git tree at ${sha}`);
  }
  return tree.tree
    .filter((entry) => entry.type === "blob" && entry.path.startsWith(prefix))
    .map((entry) => entry.path.slice(prefix.length));
}

function dashboardFiles(paths) {
  const best = new Map();
  // Dashboard Icons publishes the same artwork in three formats. Keep every filename
  // (including the light/dark variants) and choose one rendition for each.
  for (const format of ["png", "webp", "svg"]) {
    for (const path of paths) {
      if (!path.startsWith(format + "/") || !path.endsWith("." + format))
        continue;
      best.set(path.slice(format.length + 1, -format.length - 1), path);
    }
  }
  return [...best.values()];
}

const icons = {
  qure: (await listFiles("qure", qureSource))
    .filter((path) => /^[A-Za-z0-9._+&!-]{1,64}\.png$/.test(path))
    .map((path) => path.slice(0, -4))
    .sort()
    .sort((a, b) => {
      const first = a.toLowerCase();
      const second = b.toLowerCase();
      return first < second ? -1 : first > second ? 1 : 0;
    }),
};
const exceptions = {};

for (const [source, base] of Object.entries(sources)) {
  const paths = await listFiles(source, base);
  const supported = {
    orz3: /^(Alpha|Color)\/[^/]+\.png$/,
    blackmatrix7: /^(?:(color|dark|mini|qure|task)\/.+\.png|matrix\/.+\.jpg)$/,
    simpleicons: /^[^/]+\.svg$/,
    lucide: /^[^/]+\.svg$/,
  };
  const assets =
    source === "dashboard"
      ? dashboardFiles(paths)
      : paths.filter((path) => supported[source].test(path));
  icons[source] = assets.sort().map((path) => {
    const stem = path.slice(0, path.lastIndexOf("."));
    const id = `${source}.${stem.replaceAll("/", "!")}`;
    const safePart = /^[A-Za-z0-9_+&.-]+$/;
    if (
      id.length <= 64 &&
      stem
        .split("/")
        .every((part) => safePart.test(part) && !/^\.+$/.test(part))
    ) {
      return id;
    }

    // Only exceptional paths need a lookup for rendering a saved icon. IDs depend
    // on the source path, so adding a similarly named icon cannot rename old IDs.
    const hash = createHash("sha256").update(path).digest("hex").slice(0, 32);
    const short = `${source}.!${hash}`;
    if (short in exceptions)
      throw new Error(`Duplicate exceptional ID: ${short}`);
    exceptions[short] = path.split("/").map(encodeURIComponent).join("/");
    return short;
  });
}

const all = Object.values(icons).flat();
if (new Set(all).size !== all.length) throw new Error("Duplicate icon ID");
if (
  all.length > 16_000 ||
  Object.values(icons).some((ids) => ids.length === 0)
) {
  throw new Error("Unexpected registry count");
}
const registry = JSON.stringify(all) + "\n";
if (Buffer.byteLength(registry) > 512 * 1024)
  throw new Error("Registry exceeds the browser limit");
const qureBase = qureSource.replace(/\/([0-9a-f]{40})\//, "@$1/");
await writeFile(join(here, "v1.json"), registry);
await writeFile(
  join(groups, "qure-icons.ts"),
  `export const QURE_BASE =
  "https://cdn.jsdelivr.net/gh/${qureBase}";

export const QURE_ICONS: readonly string[] = [
${icons.qure.map((id) => "  " + JSON.stringify(id) + ",").join("\n")}
];
`,
);
await writeFile(
  join(groups, "icon-exceptions.json"),
  JSON.stringify(exceptions, null, 2) + "\n",
);
console.table(
  Object.fromEntries(
    Object.entries(icons).map(([source, ids]) => [source, ids.length]),
  ),
);
console.log(`${all.length} icons, ${Buffer.byteLength(registry)} bytes`);
