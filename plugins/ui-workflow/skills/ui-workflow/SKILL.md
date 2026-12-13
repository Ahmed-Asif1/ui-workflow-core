---
name: ui-workflow
description: Check UI edits and pull requests for newly introduced visual, accessibility, contrast, layout, and frontend security bugs using ui-workflow MCP tools or CLI, and open local UI Design Studio for Before/After review.
---

# UI Workflow — Visual, Accessibility & Security Checks

Use this skill whenever the user asks to check, audit, polish, or visually diff a web UI, prepare PR proof, or open UI Design Studio.

## Quick Setup (One-Time)

If the `ui-workflow` / `ui-workflow-mcp` command is not installed globally yet:
- From a local checkout of `ui-design-tools`: `npm i -g ./packages/workflow-core`
- Or install the self-contained Claude Desktop extension (`.mcpb`): run `npm run mcp:pack-mcpb` and double-click `output/deliverables/ui-design-studio.mcpb`.

## Daily Workflow

1. **After editing frontend files (HTML, CSS, JSX, TSX)**:
   - Call the `audit_ui_quality` MCP tool (or run `ui-workflow audit --compact`).
   - Fix any accessibility, contrast (`>= 4.5:1` body text, `>= 3:1` large text and UI controls), layout overflow, or frontend security issues found.
   - Never use unsafe HTML injection (`dangerouslySetInnerHTML`, `innerHTML`, `eval`) or leak secrets in `NEXT_PUBLIC_*` / `VITE_*` variables.

2. **Before opening a pull request**:
   - Call the `visual_diff` MCP tool (or run `ui-workflow diff --base main --deterministic --pr-proof`).
   - By default, `diff` highlights **only newly introduced issues in this PR**, shows how many older issues were fixed, collapses unchanged pre-existing warnings, and outputs a ready-to-copy fix prompt.
   - To compare two preview URLs (Vercel, Netlify, Cloudflare): `ui-workflow diff --url <preview-url> --base-url <live-url> --deterministic --pr-proof`.
   - To hide dynamic timestamps, avatars, or live feeds during screenshots: pass `--mask ".timestamp,.avatar"` or add `maskSelectors` to `.ui-workflow.json`.

3. **Save a local visual baseline**:
   - Call `save_baseline` (or run `ui-workflow baseline --render --deterministic`).

4. **One-command project setup**:
   - Run `ui-workflow init --yes --ci --agent-hooks` to auto-detect stack and routes, write `.ui-workflow.json`, add a safe PR GitHub Action, and install editor check hooks.

5. **Open the local desktop app (UI Design Studio)**:
   - Run `ui-workflow studio` inside any project folder (or `npm run studio` from the `ui-design-tools` checkout).
   - Install Studio as a standalone desktop window in Chrome, Edge, or Arc via the address bar **Install App** button.

## Safety Rules

- Static checks never execute untrusted repository code or `npm install` scripts.
- Only enable `--trust-build` on repositories you trust locally; never combine `--trust-build` with GitHub Actions `pull_request_target` on fork PRs.
- Use `check_color_contrast` before choosing custom color pairs, and `list_skills` / `get_skill_guidance` to load project design rules.
