# Group icon registry

FIRC uses one searchable catalog for group icons. The picker displays 36 results at a time and the browser loads thumbnails as needed. Saved icons use the same optional `icon` field, including in YAML and exported groups. Existing Qure IDs such as `YouTube` still resolve to their original pinned PNGs. Changing only an icon uses the group's icon endpoint without applying routing rules.

The picker retrieves [v1.json](v1.json) from the existing FIRC repository on GitHub Raw. This file is outside the frontend build and Entware package. Merging the registry file into upstream `main` makes it available at the URL compiled into the WebUI. For a pre-merge preview, use a browser test route to serve the checked-in JSON at that URL. No separate repository, release asset, or hosting setup is required.

The browser validates the catalog and caches a successful download in memory for the page lifetime in addition to the browser's HTTP cache. A short-lived sandboxed frame sends the request from an opaque origin without credentials or a referrer. The request times out after eight seconds and is capped at 512 KiB and 16,000 IDs. If it fails, the picker keeps the complete original Qure list and the ability to clear a selection. The next open retries the index. Existing selections resolve from their stored IDs even if the registry is missing. Failing images leave their slot empty.

Image URLs use fixed HTTPS origins and pinned commits. FIRC renders images as external `<img>` resources with no referrer. The catalog contains only IDs. No provider receives group names, configuration, or the URL of the router.

## Sources and credits

| Collection | Icons | Assets | Terms |
| --- | ---: | --- | --- |
| [Qure by Koolson](https://github.com/Koolson/Qure) | 347 | PNGs in the original `IconSet/Color` subset via jsDelivr | [Upstream attribution and noncommercial terms](https://github.com/Koolson/Qure/blob/b16b260625f873266f6a6a9b88710132774997b8/README.md) |
| [Orz-3/mini](https://github.com/Orz-3/mini) | 753 | `Alpha` and `Color` PNGs via GitHub Raw | [README permits remote references](https://github.com/Orz-3/mini/blob/0e2bab71d8dbe512db9b5e7a9000a5661dd0e327/README.md) |
| [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script/tree/master/icon) | 1,988 | PNG and JPG collections under `icon/` via GitHub Raw | [Repository GPL-2.0 text](https://github.com/blackmatrix7/ios_rule_script/blob/0b6897dc17e0c513d25449c935a9694818e32f0c/LICENSE) |
| [Dashboard Icons by Homarr Labs](https://github.com/homarr-labs/dashboard-icons) | 5,004 | SVG, WebP or PNG via GitHub Raw, including light/dark variants | [Apache-2.0](https://github.com/homarr-labs/dashboard-icons/blob/a3b1928ca23eb004d33577c7473474aeb0d58bef/LICENSE) |
| [Simple Icons](https://github.com/simple-icons/simple-icons) | 3,478 | SVG via GitHub Raw | [CC0 project license](https://github.com/simple-icons/simple-icons/blob/7dad6e38d8e8b8081e75d0a6d9a245e4d3f3e097/LICENSE.md) and [individual icon terms and trademark disclaimer](https://github.com/simple-icons/simple-icons/blob/7dad6e38d8e8b8081e75d0a6d9a245e4d3f3e097/DISCLAIMER.md) |
| [Lucide Icons and Contributors](https://github.com/lucide-icons/lucide) | 2,181 | SVG from `icons/` via GitHub Raw | [ISC and Feather/MIT notices](https://github.com/lucide-icons/lucide/blob/a0a9aa6f81ba6d9edce3d93eef9ca1326d24b3a0/LICENSE) |
| **Total** | **13,751** | | |

All artwork comes directly from its source. Brands and logos may carry their own terms.

## Rebuilding the index

Run `node tools/icon-registry/generate.mjs` with Node.js 22.18+ from the repository root. The generator reads complete Git trees at pinned SHAs without downloading image data. It writes the external manifest, the original Qure fallback list, and a small frontend table for paths that cannot be represented directly in a 64-character ID. To reproduce offline, pass a directory of saved recursive GitHub tree JSON responses named after the providers (`qure.json`, `orz3.json`, and so forth).

IDs encode the source and, where needed, the relative directory with `!` as the separator. Two paths in the current snapshot use hashed IDs. The generator checks for collisions and validates that input revisions and output sizes match the runtime contract. Dashboard Icons uses one format per filename, preferring SVG, WebP, then PNG. Different filenames remain separate choices.

Treat published source pins and path encodings as part of the persisted ID contract. A refresh must preserve the original URL mapping for already-published IDs, including hashed paths and Dashboard filenames whose preferred format changes. Check the registry and saved icon tests after regeneration.
