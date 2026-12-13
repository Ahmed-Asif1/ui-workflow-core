# `@ui-workflow/core`

[![npm version](https://img.shields.io/npm/v/%40ui-workflow%2Fcore?color=2563eb&label=%40ui-workflow%2Fcore)](https://www.npmjs.com/package/@ui-workflow/core)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-22c55e)](https://github.com/Ahmed-Asif1/ui-workflow-core/blob/main/LICENSE)
[![Node.js >= 20.11](https://img.shields.io/badge/node-%3E%3D20.11.0-339933)](https://nodejs.org/)
[![GitHub Action](https://img.shields.io/badge/GitHub%20Action-PR%20Proof-2563eb?logo=githubactions&logoColor=white)](https://github.com/Ahmed-Asif1/ui-workflow-core)
[![MCP Server](https://img.shields.io/badge/MCP%20Server-24%20tools%20%7C%206%20compact-6366f1)](https://github.com/Ahmed-Asif1/ui-workflow-core/blob/main/docs/mcp-directory-listing.md)

**Open-source visual regression testing, `axe-core` accessibility, WCAG 2.2 contrast, responsive layout, and frontend security verification for every pull request — 100% local & Apache-2.0, with zero SaaS account or SDK code changes.**

Add the 1-minute **GitHub Action** for sticky Before/After PR proofs + SARIF reports, install the **Claude Code plugin**, connect the **Model Context Protocol (MCP) server** to Cursor / Claude / Codex / Antigravity, or run via CLI across **Next.js**, **React** (Vite & CRA), **Tailwind CSS**, **shadcn/ui**, and static web apps (with automatic monorepo web-subfolder detection).

---

## Interactive Proof Viewer Preview

Every PR or local diff can generate a self-contained, CSP-safe Before/After HTML proof viewer (`ui-workflow proof view`) with an interactive image slider, severity/route filters, `bundleSha256` integrity badge, and 1-click **Copy AI Fix Prompt**:

![UI Workflow Interactive Proof Viewer — Before/After slider, WCAG contrast findings, and 1-click Copy AI Fix Prompt](https://raw.githubusercontent.com/Ahmed-Asif1/ui-workflow-core/main/docs/assets/proof-viewer-preview.png)

---

## Choose Your Path (30 Seconds)

| Goal | Run this |
| --- | --- |
| **Verify every GitHub PR** | Add `uses: Ahmed-Asif1/ui-workflow-core@v0.2.5` (below) |
| **Check your repo right now** | `npx @ui-workflow/core check --changed-only --compact` |
| **Audit with live Chromium + axe-core** | `npx @ui-workflow/core audit --render` |
| **Get a paste-ready AI fix prompt** | `npx @ui-workflow/core audit --fix-prompt` |
| **Wire Cursor / Claude / Codex MCP** | `npx @ui-workflow/core connect --auto` |
| **Open the local Studio visual workbench** | `npx @ui-workflow/core studio` *(Node >= 22.13)* |

---

## 1-Minute GitHub Action PR Proof

Drop into `.github/workflows/ui-proof.yml` to post a single sticky Before/After PR comment and interactive HTML proof report on every pull request (highlighting only newly introduced issues):

```yaml
name: UI PR Proof
on: [pull_request]
permissions:
  contents: read
  pull-requests: write
jobs:
  ui-proof:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: Ahmed-Asif1/ui-workflow-core@v0.2.5
```

## 1-Command Claude Code Plugin & Offline Proof Bundles

Install the MCP server, `ui-workflow` & `security-review` skills, and `/ui-workflow:ui-check` + `/ui-workflow:ui-diff` slash commands in Claude Code:

```bash
claude plugin marketplace add Ahmed-Asif1/ui-workflow-core
claude plugin install ui-workflow@ui-workflow
```

Pack, view offline, or push redacted SHA-256 verified **Proof Bundle v1** artifacts from CI or locally:

```bash
npx @ui-workflow/core proof pack --base main --render --out ./proof-bundle
npx @ui-workflow/core proof view ./proof-bundle --out ./proof-viewer.html
```

---

## Requirements

- **CLI & AI Editor Tools (`check`, `watch`, `ignore`, `audit`, `diff`, `baseline`, `init`, `doctor`, `run`, `connect`, `completion`)**: **Node.js `>= 20.11.0`** (works on Node 20 LTS, 22, and newer).
- **Local Studio (`npx @ui-workflow/core studio`)**: **Node.js `>= 22.13.0`** (uses built-in local storage). On Node 20, upgrade in one line with `nvm install 22 && nvm use 22` (or download Node 22 LTS from nodejs.org).
- **Live Screenshots**: Automatically reuses your installed **Google Chrome**, **Microsoft Edge**, or **Chromium** (no 150 MB download needed). If `playwright` is missing, static audits and diffs still finish cleanly and print `npm i -g playwright` to unlock screenshots.
- **API keys**: None required. Everything runs locally with zero external uploads.

---

## 30-Second Local CLI Quick Start

Run directly with **`npx`** — zero global install and zero Linux `EACCES` permission errors:

```bash
# 1. Diff-aware verification after any UI edit (auto-detects running dev server)
npx @ui-workflow/core check --changed-only --compact

# 2. Full static audit (or add --render for live Chromium + axe-core checks)
npx @ui-workflow/core audit

# 3. Compare your branch against main (highlights only newly introduced issues)
npx @ui-workflow/core diff . --base main --pr-proof

# 4. Print a ready-to-paste fix prompt for Cursor, Claude Code, Codex, or Antigravity
npx @ui-workflow/core audit --fix-prompt

# 5. Watch UI/CSS files on save (<300ms SHA-256 cached status line)
npx @ui-workflow/core watch

# 6. Compare a live PR preview URL against production (interactive HTML report)
npx @ui-workflow/core diff \
  --url https://pr-42-my-app.vercel.app \
  --base-url https://my-app.vercel.app \
  --routes /,/pricing \
  --pr-proof --export-report ui-workflow-report
```

Optional global install (so you can type `ui-workflow` directly) or update to latest:

```bash
npm i -g @ui-workflow/core
npm i -g @ui-workflow/core@latest
```

Example terminal output:

```text
ui-workflow audit  WARN  86/100  (nextjs-app · 14 files · 42ms)
  Security: passed (0)  |  Craft & A11y: warning (2)  |  Checks: static only

  [MEDIUM] WCAG_CONTRAST_FAILURE  app/page.tsx:28
    Fix: Increase text contrast between #94a3b8 and #ffffff to at least 4.5:1.
  [MEDIUM] MISSING_FOCUS_VISIBLE  app/globals.css:1
    Fix: Add a visible :focus-visible outline or ring so keyboard users can see focus.

Summary: 2 medium (2 unique issues)
Tip: Run `ui-workflow audit --fix-prompt` for a ready-to-paste AI fix prompt.
```

Daily commands once installed:

```bash
# Auto-detect your stack and pages (up to 8), create .ui-workflow.json,
# add a safe GitHub Actions PR workflow, and wire AI editor hooks
ui-workflow init --ci --agent-hooks

# Print a ready-to-paste AI fix prompt for Cursor, Claude Code, Codex, or Antigravity
ui-workflow audit --fix-prompt

# Compare your branch against main (shows only new issues by default)
ui-workflow diff --base main --mask ".timestamp,.avatar" --deterministic --pr-proof

# Include real desktop/mobile/dark browser checks (uses Chrome/Edge + playwright)
ui-workflow audit --render

# Wire MCP into Cursor, Claude Code, Claude Desktop, Codex, Antigravity, or OpenCode
ui-workflow connect --auto

# Open the local Studio workbench (requires Node >= 22.13.0)
ui-workflow studio
```

---

## Shell Tab-Completion

Enable command and flag autocomplete in your shell with `ui-workflow completion`:

- **PowerShell** (current session, or add to `$PROFILE`):
  ```powershell
  ui-workflow completion powershell | Invoke-Expression
  # Permanent: Add-Content -Path $PROFILE -Value 'ui-workflow completion powershell | Invoke-Expression'
  ```
- **Bash** (`~/.bashrc`):
  ```bash
  eval "$(ui-workflow completion bash)"
  ```
- **Zsh** (`~/.zshrc`):
  ```zsh
  eval "$(ui-workflow completion zsh)"
  ```
- **Fish** (`~/.config/fish/config.fish`):
  ```fish
  ui-workflow completion fish | source
  ```

---

## Why Developers Use `@ui-workflow/core`

- **100% local, zero screenshot upload**: Runs on your machine or your own CI runner. No cloud account, no hosted SaaS lock-in, and no proprietary cloud/billing code in the public npm package.
- **Real-time browser runtime health (`v0.2.0`)**: Detects broken `<img>` elements, failed HTTP asset/API requests (with route & status), deduplicated console errors and uncaught page crashes, slow main images, and page jumps while loading — surfaced in plain English under **Loading & errors**.
- **Zero-noise daily ergonomics**: Git diff-aware `--changed-only` mode (with `--base <ref>`), lightweight `ui-workflow watch` (<300ms SHA-256 cached status on save), and 1-click **Ignore** finding suppression in `.ui-workflow.json` (`ignoreRules`, with undo; critical security rules remain non-ignorable).
- **First-class AI agent discovery**: Single-call `verify_ui_change` MCP tool & `ui-workflow check --changed-only --compact` returning a compact token-budgeted JSON packet (`verdict`, `counts`, capped `topIssues`, `nextAction`), full MCP annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), and idempotent `--rules` generation for Cursor (`.cursor/rules/ui-workflow.mdc`), Claude Code (`CLAUDE.md`), and `AGENTS.md`.
- **Plain-English Workflow Studio**: Local visual workbench (`ui-workflow studio`) with `Ctrl+K` / `Cmd+K` Command Palette, clickable numbered screenshot issue pins, 1-click **Create Linear issue** / GitHub Issue / Slack alert, 6 ready-to-run Automations, 3-lane parallel Visual Editor, honest verdicts, expandable Recent Runs, and live SSE progress with 1-click Cancel.
- **Fast parallel execution**: Shared single-launch Chromium pool (`2.16×` faster multi-route capture), per-file SHA-256 static audit cache, live `localhost` dev-server detection, and zero-paste Vercel/Cloudflare/Netlify preview detection.
- **Zero SDK or test code changes**: Compare live preview URLs (`--url` / `--base-url`), Git branches (`--base main`), or saved local baselines without modifying your tests.
- **One pass for visual + accessibility + security**: Combines pixel visual diffs, WCAG contrast, `320/390/768/1440px` responsive overflow, keyboard focus/accessibility, and frontend security checks (exposed client env secrets, XSS sinks, unsafe links, Next.js `'use client'` boundaries, Tailwind v4 resets) with per-rule penalty capping so repeated minor hints never drown out real blockers.
- **New issues only by default (`--new-only`)**: Existing repos are not flooded with old warnings. PR comments highlight newly introduced bugs, count fixed issues, collapse unchanged items, and include a copyable AI fix prompt.
- **Anti-flake screenshots**: Waits for web fonts, pauses CSS animations and blinking carets, masks dynamic selectors (`--mask`), supports `--deterministic` clock/random freezing, and retries once automatically before flagging a visual regression.
- **Works across React stacks**: Supports Next.js (App & Pages Router), React + Vite, Create React App (`public/index.html`), Static HTML, and monorepo subfolders (`frontend/`, `client/`, `web/`, `apps/*`).

---

## How This Compares to Argos CI, Percy & Chromatic

External tools vary by plan and setup; this compares default, documented capabilities today:

| Capability | `@ui-workflow/core` + Studio | Argos CI | Percy (BrowserStack) | Chromatic |
| --- | --- | --- | --- | --- |
| **Runs 100% locally with zero SaaS account or screenshot upload** | Yes (CLI, Git worktree, local Studio) | Self-hostable, hosted-first SaaS | Cloud SaaS | Cloud SaaS |
| **Compares live preview URLs or Git branches with zero SDK/test code changes** | Yes (`diff --url ... --base-url ...` or `--base main`) | Uses Playwright/Cypress/SDK uploads | Uses Percy SDK/CLI snapshot hooks | Storybook-first (Playwright/Cypress add-on) |
| **Visual diff + WCAG contrast + responsive overflow + keyboard a11y + frontend security checks in one pass** | Yes (static + rendered QA together) | Visual diffs + ARIA snapshots | Visual diffs + visual review | Visual diffs + Storybook checks |
| **Highlights only newly introduced PR issues (`--new-only`) + `--fix-prompt`** | Yes (`--new-only` default + SARIF + `--fix-prompt`) | Visual change diffing | Visual change diffing | Visual & story change diffing |
| **AI editor integration via MCP** | Yes — local stdio MCP (24 full tools or 6-tool `--profile compact` led by `verify_ui_change`), works offline | Yes (Argos MCP server) | Yes (BrowserStack/Percy MCP) | Yes (Chromatic / Storybook MCP) |
| **Local Studio Desktop App (PWA) with reviewed Apply & 1-click Undo** | Yes (installable local PWA, no cloud account) | Web dashboard | Web dashboard | Web dashboard |
| **Hosted team approval gates & cloud baseline history** | Optional / Planned | Yes (mature) | Yes (mature) | Yes (mature) |

---

## Self-Contained GitHub Actions Step

Copy this into `.github/workflows/ui-workflow-pr.yml` (or run `ui-workflow init --ci` to generate the full workflow with sticky PR comments and artifact upload):

```yaml
- name: Set up Node.js
  uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0
  with:
    node-version: '22'

- name: Run UI Workflow PR Proof
  env:
    PREVIEW_URL: ${{ github.event.deployment_status.target_url }}
    BASE_URL: ${{ vars.UI_WORKFLOW_BASE_URL }}
    BASE_REF: ${{ github.base_ref }}
  run: |
    if [ -n "$PREVIEW_URL" ] && [ -n "$BASE_URL" ]; then
      npx -y @ui-workflow/core diff \
        --url "$PREVIEW_URL" \
        --base-url "$BASE_URL" \
        --pr-proof --export-report ui-workflow-report > ui-workflow-proof.md
    else
      npx -y @ui-workflow/core diff . \
        --base "origin/${BASE_REF:-main}" \
        --pr-proof --export-report ui-workflow-report > ui-workflow-proof.md
    fi
```

---

## MCP Server & Claude Plugin Setup

### Automatic Editor Setup

```bash
ui-workflow connect --auto
```

Detects installed editors (**Cursor**, **Claude Code**, **Claude Desktop**, **Codex**, **Antigravity**, **OpenCode**), previews a secret-redacted diff, and writes safe configs with `.bak` backups.

### Manual MCP Config (Cursor, Claude Desktop, Smithery)

Full profile (default — **24 tools** including `audit_ui_quality`, `visual_diff`, `save_baseline`, `check_color_contrast`, `list_skills`, `get_skill_guidance`, and reviewed revisions):

```json
{
  "mcpServers": {
    "ui-design-workflow": {
      "command": "npx",
      "args": ["-y", "-p", "@ui-workflow/core", "ui-workflow-mcp", "--standalone", "~/.ui-workflow/studio-state"]
    }
  }
}
```

Compact profile (**6 daily tools**: `verify_ui_change`, `audit`, `diff`, `fix_plan`, `baseline`, `project_rules`):

```json
{
  "mcpServers": {
    "ui-design-workflow": {
      "command": "npx",
      "args": ["-y", "-p", "@ui-workflow/core", "ui-workflow-mcp", "--standalone", "~/.ui-workflow/studio-state", "--profile", "compact"]
    }
  }
}
```

### Claude Plugin (`Settings → Plugins`)

```bash
claude plugin marketplace add Ahmed-Asif1/ui-workflow-core
claude plugin install ui-workflow@ui-workflow-core
```

---

## Core CLI Commands

| Command | What it does |
| --- | --- |
| `ui-workflow audit [dir\|url]` | Scans code (and optional `--render` views at `320/390/768/1440px` + dark mode) for accessibility, WCAG contrast, overflow, and security bugs with evidence-calibrated 4-pillar scoring (`Security /30`, `Tests /25`, `UI & A11y /25`, `Depth /20`). Supports `--fix-prompt`, `--compact`, `--pr-summary`, `--sarif`, `--export-report`. |
| `ui-workflow diff [dir\|url]` | Compares Before vs After (preview URLs, `--base main` read-only Git worktree, or saved baseline). Defaults to `--new-only`; supports `--fix-prompt`, `--mask`, `--deterministic`, `--pr-proof`, and `--export-report`. |
| `ui-workflow proof pack [dir]` | Writes a local, redacted, SHA-256-verified Proof Bundle v1 (`manifest.json`, `findings.json`, `fix-prompt.md`, `screenshots/`) from a diff run — zero network upload. |
| `ui-workflow proof view <bundleDir>` | Generates a self-contained, CSP-safe offline HTML proof viewer (Before/After slider, findings filters, 1-click Copy AI Fix Prompt, `bundleSha256` badge). |
| `ui-workflow proof push <bundleDir> --endpoint <url>` | Generic, vendor-neutral Proof Bundle v1 uploader (reads `UI_WORKFLOW_UPLOAD_TOKEN` from env; verifies SHA-256 before upload; zero hardcoded SaaS URLs). |
| `ui-workflow telemetry [status\|on\|off\|clear]` | Manages opt-in local anonymous telemetry (`~/.ui-workflow/telemetry-events.jsonl`). Off by default and automatically off in CI (`CI=true`, `GITHUB_ACTIONS`, `DO_NOT_TRACK=1`); zero network transmission. |
| `ui-workflow init [dir]` | Auto-detects stack and pages (up to 8), creates or merges `.ui-workflow.json`, and optionally adds `--ci`, `--hook`, `--connect`, and `--agent-hooks`. |
| `ui-workflow baseline [dir\|url]` | Saves a local visual and quality baseline in `.ui-workflow/baselines/<name>/` (or `--list` to view saved baselines). |
| `ui-workflow run [recipe] [dir]` | Runs sequential check recipes (`pr-visual-proof`, `branch-visual-diff`, `pre-push-guardrail`, `multi-route-dev-audit`, `figma-to-code-check`, `ai-fix-loop`) or exports GitHub Actions YAML (`--export-yaml`). |
| `ui-workflow studio [dir]` | Opens the local Studio visual workbench (`http://127.0.0.1:4318`) with the current folder loaded and global state in `~/.ui-workflow/` (requires Node.js `>= 22.13.0`). |
| `ui-workflow connect --auto` | Finds installed AI editors, previews redacted diffs, and connects `ui-workflow-mcp` with `.bak` backups. |
| `ui-workflow doctor [dir]` | Checks Node.js compatibility (CLI/MCP vs Studio), browser engine, stack detection, and connected AI editors. |
| `ui-workflow completion [shell]` | Prints tab-completion scripts for `powershell`, `bash`, `zsh`, or `fish`. |

---

## Project Configuration (`.ui-workflow.json`)

`.ui-workflow.json` is strictly data-only (never executes arbitrary shell commands):

```json
{
  "version": 1,
  "framework": "nextjs-app",
  "routes": ["/", "/pricing"],
  "includeDirs": ["app", "components"],
  "maskSelectors": [".timestamp", "[data-dynamic-clock]"],
  "mustPreserve": ["Keep primary navigation keyboard accessible"],
  "ignoreChecks": ["MISSING_REDUCED_MOTION_SUPPORT"]
}
```

Critical security rules (such as exposed secrets and unsafe DOM/XSS sinks) cannot be disabled via `ignoreChecks`.

---

## Programmatic Exports

Import core modules directly in Node.js (`>= 20.11.0` for CLI/audit/diff modules; `>= 22.13.0` for durable SQLite ledger/Studio):

- `@ui-workflow/core/ui-quality-security` — `auditUiQualityAndSecurity`, `buildAuditFixPrompt`, `formatAuditPrMarkdown`, `formatAuditSarif`
- `@ui-workflow/core/visual-baseline` — `saveVisualBaseline`, `runVisualDiff`, `buildAiFixPromptFromDiff`, `formatPrProofMarkdown`
- `@ui-workflow/core/report-export` — `exportShareableAuditReport`, `computeAuditDelta`
- `@ui-workflow/core/project-init` — `detectProjectStackAndRoutes`, `buildSafeCiWorkflowYaml`
- `@ui-workflow/core/runner` — `startRun`, `resumeRun`, `statusRun`, `listRuns`, `cancelRun`, `recordEvidence`, `decideRun`
- `@ui-workflow/core/mcp-server` / `@ui-workflow/core/studio-server` — local MCP stdio server and loopback Studio HTTP server

---

## Local Privacy & Open-Core Boundaries

- `@ui-workflow/core` is 100% open-source under **Apache-2.0** and ships zero proprietary cloud sync or billing code.
- Everything runs locally on loopback (`127.0.0.1`) or local stdio MCP. Source files and screenshots are never uploaded to external servers.
- First-time Studio launches include a dismissible **6-step Quick Guide** and interactive spotlight tour (re-openable anytime from the **`? Guide`** button in the top bar or **Settings → General**) plus a **Transition style** setting (**Subtle** default or classic **Curtain** wipe under **Settings → Appearance**). Redacted run logs live inside Review → **Diagnostics & Export**.
- Optional sign-in with Google, GitHub, or GitLab (including optional `STUDIO_AUTH_BROKER_URL` loopback SSO) lets you browse and pull repositories directly inside Studio; everything also works 100% offline without signing in.
- Static audits and preview-URL diffs never execute untrusted repository npm scripts.
- Proposals are staged and validated on separate copies; originals are only updated through reviewed Apply (with exact-hash verification and 1-click Undo).

## License

Licensed under the **Apache License 2.0**. See [LICENSE](./LICENSE) for full terms.
