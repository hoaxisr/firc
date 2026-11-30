#!/usr/bin/env node
import { writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const COMMIT = process.argv[2] ?? "b16b260625f873266f6a6a9b88710132774997b8";
const OUT = resolve(dirname(fileURLToPath(import.meta.url)), "../src/modules/groups/qure-icons.ts");
const NAME = /^[A-Za-z0-9._+&!-]{1,64}$/;

const headers = { "User-Agent": "firc-icon-generator" };
if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
const api = `https://api.github.com/repos/Koolson/Qure/contents/IconSet/Color?ref=${COMMIT}`;
const res = await fetch(api, { headers });
if (!res.ok) throw new Error(`GitHub API ${res.status}: ${await res.text()}`);
const names = (await res.json())
  .filter((item) => item.type === "file" && item.name.endsWith(".png"))
  .map((item) => item.name.slice(0, -4))
  .filter((name) => NAME.test(name))
  .sort((a, b) => a.localeCompare(b, "en"));

await writeFile(
  OUT,
  `export const QURE_BASE = "https://cdn.jsdelivr.net/gh/Koolson/Qure@${COMMIT}/IconSet/Color/";

export const QURE_ICONS: readonly string[] = ${JSON.stringify(names)};
`,
);
console.log(`${names.length} icons -> ${OUT}`);
