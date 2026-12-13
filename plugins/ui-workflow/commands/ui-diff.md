---
description: Compare current UI changes against main, a baseline, or a preview URL (new issues only)
---

Compare the current project's UI changes against the base branch (`main`), a saved baseline, or the user's provided Before/After preview URLs using the `visual_diff` MCP tool (or `ui-workflow diff --base main --deterministic --pr-proof`).

Highlight only newly introduced issues in this PR by default, note how many older issues were fixed, and provide a concise fix plan if any new visual, accessibility, or security regressions were found.
