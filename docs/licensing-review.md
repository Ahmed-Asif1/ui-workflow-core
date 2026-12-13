# Licensing and commercial-use review

Reviewed 2 December 2026 for a SaaS/startup launch (updated 5 December 2026 to record the open-core Apache-2.0 / proprietary split). Engineering review of the repository's dependency tree, vendored assets and runtime boundaries; it is not legal advice. Re-run the scan after adding dependencies or assets.

## Verdict

The shipped product surface has no copyleft blocker. Studio and `packages/workflow-core` are MIT/ISC/BSD/Apache-2.0 only, including the MPL-2.0 build-time CSS tool. Four items need action or an explicit decision, and one commercial gap exists at repository level.

The risks are in the hub's optional tooling (FFmpeg, Remotion, GSAP), in retained third-party reference images, and in vendor skills that must never be redistributed.

## Findings

| # | Item | Licence | Severity | Status |
|---|---|---|---|---|
| 1 | `ffmpeg-static` 5.2.0 (optional, hub video capture/render) | GPL-3.0-or-later | Medium | Decide distribution model |
| 2 | Remotion 4.0.541 template | Custom Free/Company terms | High if shipped as a feature | Not installed; decision required |
| 3 | GSAP 3.15.1 (`standard` no-charge licence) | Proprietary no-charge | Medium | Documented boundary; re-check before builder work |
| 4 | Reference images in `references/` | Unverified / third-party | Medium | Already process-controlled; keep excluded |
| 5 | Vendor skills (Anthropic `frontend-design`, `pptx`) | Restrictive proprietary | High if redistributed | Absent and excluded; keep it that way |
| 6 | Provider logos (`openai.svg`, `claude.svg`, …) | Icon MIT; trademarks separate | Low | Nominative use only |
| 7 | Root `LICENSE` + `packages/workflow-core/LICENSE` (`Apache-2.0`); `THIRD_PARTY_NOTICES` pending | Proprietary root / `Apache-2.0` core | Low (notices remaining) | Open-core licenses added; generate `THIRD_PARTY_NOTICES.md` before hosted SaaS launch |
| 8 | Provider API terms (incl. optional BYOK Firecrawl `/v1/scrape`) | Contractual, not copyright | Medium | BYOK today; no SDK bundled; re-check if proxied |
| 9 | Optional ecosystem references (`@upstash/context7-mcp`, `jakubkrehel/skills`) | MIT | Low | Audited 13 Dec 2026: Context7 is an optional external recommendation (not bundled); `jakubkrehel/skills` is MIT; hub ships first-party Apache-2.0 `skills/wcag-22-accessibility` |

## Details

### 1. `ffmpeg-static` is GPL-3.0

`package.json` lists `ffmpeg-static` 5.2.0 as an optional dependency; `automation.mjs` loads it for capture and `docs/video-mcp-workflow.md` uses it with `libx264` for video rendering.

GPL obligations trigger on conveying the binary, not on running it. Running FFmpeg on your own servers to serve customers is not distribution. Shipping it inside a desktop installer, Docker image, `.mcpb`, or npm tarball is.

The current packaging is already safe: `scripts/pack-mcpb.mjs` emits only `manifest.json`, `icon.png` and a single bundled `server/entry.mjs`, and `packages/workflow-core/package.json` excludes `video-mcp.mjs`/`video-render.mjs` from the published files. Keep it that way, or replace the dependency with an LGPL FFmpeg build, or require a system FFmpeg on the user's PATH.

Separately: H.264 encoding carries patent-pool considerations independent of the GPL. Fine for internal or low-volume use; review before selling video rendering as a paid feature at scale.

### 2. Remotion is not open source

`scripts/remotion-gsap-template/package.json` pins Remotion 4.0.541. Its licence is custom Free/Company terms, free only within the personnel threshold it defines, with different permissions for template-generated and user-uploaded compositions. [docs/motion-toolkit.md](motion-toolkit.md) already records this boundary.

It is not installed and not part of Studio's dependency tree, so nothing is owed today. Before any paid video feature: confirm headcount eligibility, buy the company licence if needed, and keep Remotion in ignored projects rather than the hub's shipped dependencies.

### 3. GSAP restricts competing builders

GSAP 3.15.1 is installed only in the Remotion template. Its standard licence permits normal site and app use but restricts no-code visual animation-building tools. A design SaaS that lets customers build animations is close to that restricted category. Keep native CSS/WAAPI or MIT Motion as the product baseline until the intended integration is confirmed.

### 4. Reference images are inspiration, not assets

`references/` holds third-party screenshots and slide JPEGs with unverified rights. They are gitignored (`*.png`, and the backup excludes binaries) and [references/README.md](../references/README.md) states they must not appear in generated sites, public repositories, product galleries or commercial packs. No action needed beyond never promoting them into a shipped asset path.

### 5. Vendor skills must stay unshipped

`installed-skill-manifest.json` records imported Anthropic `frontend-design` and `pptx` skills with restrictive terms. [RESTORE.md](../RESTORE.md) already excludes them from recovery and states the fingerprints do not grant redistribution rights. `.claude/skills/` is gitignored and currently absent. If the product ever bundles agent skills, ship only first-party or permissively licensed ones (Impeccable and the Playwright skills are Apache-2.0 with notices).

### 6. Provider logos

The provider SVGs come from Lobe icons (MIT, notice retained) or Lucide (ISC, notice retained). Copyright is cleared; trademarks are not. Use them only to identify the integration, with no implied endorsement, and avoid them in marketing claims.

### 7. Open-core licensing & commercial hygiene

Open-core license boundary established on 5 December 2026:

- **Root repository (`LICENSE`)**: Proprietary, all rights reserved for the private monorepo/hub (`ui-design-tools`) and future hosted Team Cloud services.
- **Standalone package (`packages/workflow-core/LICENSE`)**: Released under **Apache License 2.0** (`"license": "Apache-2.0"` in `packages/workflow-core/package.json`, included in `"files"` for public npm publishing under `@ui-workflow/core`). Copyright holder: Ahmed Asif / UI Design Studio contributors.
- **Remaining gap**: Generate a `THIRD_PARTY_NOTICES.md` from lockfiles before commercial/enterprise SaaS launch.

### 8. Provider terms

Studio is BYOK (`api-byok` auth boundary), so customer keys carry customer terms and there is no API resale question. If the hosted service later fronts platform keys, review each provider's commercial terms for resale, caching, retention and rate limits before launch.

## Shipped-surface inventory

| Lockfile | Entries | Licences |
|---|---|---|
| `package-lock.json` (hub) | 52 | MIT 31, ISC 12, Apache-2.0 3, BSD-2-Clause 1, `(MIT OR GPL-3.0-or-later)` 1, `(MIT AND Zlib)` 1, GPL-3.0-or-later 1, unknown 1 |
| `packages/workflow-core/package-lock.json` | 96 | MIT 85, ISC 7, BSD-3-Clause 2, BSD-2-Clause 1 |
| `work/ui-design-studio/package-lock.json` | 68 | MIT 31, Apache-2.0 22, MPL-2.0 12, ISC 1, BSD-3-Clause 1 |
| `scripts/remotion-gsap-template/package-lock.json` | 294 | Mixed; 6 Remotion, 1 GSAP standard licence |

Notes:

- `jszip` is dual `(MIT OR GPL-3.0-or-later)`; use it under MIT.
- `lightningcss` (MPL-2.0, build-time via Vite) is file-level copyleft: no obligation unless those files are modified, in which case publish the modified files.
- `axe-core` (4.14.1, MPL-2.0, optional dependency in `packages/workflow-core`) is file-level copyleft: consumed unmodified at runtime under `audit --render` for WCAG 2.0/2.1/2.2 checks; no obligation unless `axe-core` source files are modified.
- `parse-cache-control` (unknown licence) is transitive through `ffmpeg-static`'s installer and is not shipped.
- Playwright is Apache-2.0. Bundling its Chromium build in a distributed app would require its notices; server-side use does not.
- Manrope is SIL OFL 1.1 with the licence text retained; do not sell the font standalone.

## Actions before public launch

1. ~~Add a proprietary `LICENSE` file~~ *(Done: root proprietary `LICENSE` and `packages/workflow-core/LICENSE` under `Apache-2.0` added 5 December 2026)*. Generate a `THIRD_PARTY_NOTICES.md` from the lockfiles (package, version, licence, repository, required notices) before commercial SaaS launch.
2. Confirm the distribution model for FFmpeg: server-only, system binary, or LGPL build.
3. Record the Remotion decision (pay, avoid, or keep it out of the product) before any video feature ships.
4. Keep GSAP out of builder functionality until its licence position is confirmed.
5. Verify the release artifact contains no `references/` images, vendor skills, or licensed template files.
6. Re-run the scan when dependencies change: enumerate `node_modules` licence fields and every `package-lock.json`, flagging AGPL, SSPL, BUSL, Commons Clause, CC-BY-NC and `SEE LICENSE`.
