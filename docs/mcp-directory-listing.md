# MCP Directory Listing Sheet (Cursor, Claude Desktop & Smithery)

Copy-paste metadata for publishing `@ui-workflow/core` (`ui-workflow-mcp`) to MCP directories.

## Summary & Positioning

- **Name**: UI Design Studio (`ui-design-workflow`)
- **Tagline**: Catch visual, accessibility, and UI security bugs before you merge — directly from your AI editor.
- **Short description (1–2 sentences)**:
  Local-first MCP server that checks Next.js, React (Vite & Create React App), and static web apps (including monorepo subfolders) for accessibility, WCAG contrast, responsive layout bugs, visual diffs, and frontend security issues. Works with zero API keys, shows only newly introduced issues on PRs, outputs ready-to-paste fix prompts, and pairs with the local Studio visual workbench.
- **Category**: Developer Tools · Frontend QA · Design & Accessibility
- **Transport**: Local stdio (`ui-workflow-mcp`)
- **Requirements**: **Node.js `>= 20.11.0`** for MCP and CLI (`>= 22.13.0` for local Studio SQLite workbench). No paid API keys required.

## Two Profiles (All Tools Active by Default)

- **Default (`--profile full`)**: All 24 tools enabled — UI security & accessibility audits, Before/After visual diffs (`visual_diff`), local baselines (`save_baseline`), WCAG contrast math (`check_color_contrast`), design skills & blueprints (`list_skills`, `get_skill_guidance`), and reviewed Studio revisions (`get_run_context`, `validate_proposal`, `check_proposal`, `submit_revision`).
- **Optional Compact (`--profile compact` or `UI_WORKFLOW_MCP_PROFILE=compact`)**: 6 focused daily tools (`verify_ui_change`, `audit`, `diff`, `fix_plan`, `baseline`, `project_rules`) for editors that prefer a minimal tool list.

### Optional Companion MCP: Context7 (Live Framework Docs)

Pair `ui-design-workflow` with [Context7](https://github.com/upstash/context7) (MIT, external — not bundled) for version-accurate React, Next.js, and Tailwind v4 API docs alongside visual/a11y verification:

```json
{
  "mcpServers": {
    "context7": {
      "command": "npx",
      "args": ["-y", "@upstash/context7-mcp"]
    }
  }
}
```

## Copy-Paste Configs

### Cursor (`.cursor/mcp.json` or Cursor Directory)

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

Compact 6-tool mode:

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

### Claude Plugins (`Settings → Plugins`) & Claude Desktop (`.mcpb` Extension)

- **Claude Plugins (Marketplace — Claude Code & Claude Desktop Settings → Plugins)**:
  This repository includes `.claude-plugin/marketplace.json` and `plugins/ui-workflow/` (with `.claude-plugin/plugin.json`, `.mcp.json`, `skills/ui-workflow/SKILL.md`, `skills/security-review/SKILL.md`, and `/ui-workflow:ui-check` + `/ui-workflow:ui-diff` slash commands):
  ```bash
  npm i -g @ui-workflow/core
  claude plugin marketplace add Ahmed-Asif1/ui-workflow-core
  claude plugin install ui-workflow@ui-design-tools
  ```
- **Claude Desktop 1-click `.mcpb` install**: Run `npm run mcp:pack-mcpb` and open `output/deliverables/ui-design-studio.mcpb` via **Claude Desktop → Settings → Extensions** (auto-attaches to running local Studio and falls back to standalone mode when Studio is closed).
- **Manual JSON**: Same `mcpServers` block as Cursor above.

### Smithery (`smithery.yaml` / Directory Entry)

- **Start command**: `npx -y -p @ui-workflow/core ui-workflow-mcp --standalone ~/.ui-workflow/studio-state`
- **Optional env**: `UI_WORKFLOW_MCP_PROFILE=compact`
- **Privacy & security**: Runs 100% locally over stdio. Static audits never execute repository scripts. Never sends source code to external servers unless the user explicitly enables an AI provider key in local Studio.
